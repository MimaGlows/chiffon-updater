package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.bundle.BundlePackConfig;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.launcher.GameEndpoint;
import dev.chiffonupdater.core.launcher.LauncherManifest;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.manifest.OptionalCategory;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.packwiz.ModSide;
import dev.chiffonupdater.server.status.ServerStatusProxyService;
import dev.chiffonupdater.server.status.StatusTargetConfig;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Immutable data models and JSON codecs for {@code <data_dir>/workspace/workspace.json} (Schema v1).
 */
public final class WorkspaceModels {
    public static final int CURRENT_SCHEMA_VERSION = 1;

    private WorkspaceModels() {
    }

    public enum ConfigSyncStrategy {
        EXCLUDE,
        PRESERVE,
        OVERWRITE;

        public static ConfigSyncStrategy parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return PRESERVE;
            }
            return switch (raw.trim().toUpperCase(Locale.ROOT)) {
                case "EXCLUDE" -> EXCLUDE;
                case "PRESERVE" -> PRESERVE;
                case "OVERWRITE" -> OVERWRITE;
                default -> throw new IllegalArgumentException(
                        "Invalid config sync strategy '" + raw + "' (expected EXCLUDE, PRESERVE, or OVERWRITE)");
            };
        }
    }

    public enum ContentSourceType {
        MODRINTH,
        LOCAL;

        public static ContentSourceType parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return LOCAL;
            }
            return switch (raw.trim().toUpperCase(Locale.ROOT)) {
                case "MODRINTH" -> MODRINTH;
                case "LOCAL" -> LOCAL;
                default -> throw new IllegalArgumentException("Invalid source type '" + raw + "'");
            };
        }
    }

    public enum ExtraItemCategory {
        MOD("mods", OptionalCategory.MOD),
        SHADERPACK("shaderpacks", OptionalCategory.SHADERPACK),
        RESOURCEPACK("resourcepacks", OptionalCategory.RESOURCEPACK),
        SAVES("saves", OptionalCategory.SAVES);

        private final String targetDir;
        private final OptionalCategory optionalCategory;

        ExtraItemCategory(String targetDir, OptionalCategory optionalCategory) {
            this.targetDir = targetDir;
            this.optionalCategory = optionalCategory;
        }

        public String targetDir() {
            return targetDir;
        }

        public OptionalCategory toOptionalCategory() {
            return optionalCategory;
        }

        public static ExtraItemCategory parse(String raw) {
            if (raw == null || raw.isBlank()) {
                throw new IllegalArgumentException("Category is required (MOD, SHADERPACK, RESOURCEPACK, or SAVES)");
            }
            return switch (raw.trim().toUpperCase(Locale.ROOT)) {
                case "MOD", "MODS" -> MOD;
                case "SHADERPACK", "SHADERPACKS", "SHADER", "SHADERS" -> SHADERPACK;
                case "RESOURCEPACK", "RESOURCEPACKS", "RESOURCE" -> RESOURCEPACK;
                case "SAVES", "SAVE", "WORLD", "WORLDS" -> SAVES;
                default -> throw new IllegalArgumentException(
                        "Invalid category '" + raw + "' (expected MOD, SHADERPACK, RESOURCEPACK, or SAVES)");
            };
        }
    }

    public enum BackgroundMode {
        SLIDESHOW,
        VIDEO,
        WEB;

        public static BackgroundMode parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return SLIDESHOW;
            }
            return switch (raw.trim().toUpperCase(Locale.ROOT)) {
                case "SLIDESHOW" -> SLIDESHOW;
                case "VIDEO" -> VIDEO;
                case "WEB" -> WEB;
                default -> throw new IllegalArgumentException(
                        "Invalid background mode '" + raw + "' (expected SLIDESHOW, VIDEO, or WEB)");
            };
        }
    }

    public record ModrinthRef(
            String projectId,
            String versionId,
            String slug,
            String downloadUrl
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("project_id", strOrNull(projectId));
            m.put("version_id", strOrNull(versionId));
            m.put("slug", strOrNull(slug));
            m.put("download_url", strOrNull(downloadUrl));
            return new JsonValue.JsonObject(m);
        }

        public static ModrinthRef fromJson(JsonValue val) {
            if (!(val instanceof JsonValue.JsonObject obj)) {
                return null;
            }
            String pid = optStr(obj, "project_id", null);
            String vid = optStr(obj, "version_id", null);
            String url = optStr(obj, "download_url", null);
            if (pid == null && vid == null && url == null) {
                return null;
            }
            return new ModrinthRef(pid, vid, optStr(obj, "slug", pid), url);
        }
    }

    public record WorkspaceSetup(
            String publicBaseUrl,
            boolean allowOfflineFallback,
            String modrinthMirrorHost,
            boolean modrinthRewriteDownloads,
            String updaterModAssetRelPath
    ) {
        public static final WorkspaceSetup DEFAULT = new WorkspaceSetup(null, true, null, false, null);

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("public_base_url", strOrNull(publicBaseUrl));
            m.put("allow_offline_fallback", new JsonValue.JsonBoolean(allowOfflineFallback));
            m.put("modrinth_mirror_host", strOrNull(modrinthMirrorHost));
            m.put("modrinth_rewrite_downloads", new JsonValue.JsonBoolean(modrinthRewriteDownloads));
            m.put("updater_mod_asset_rel_path", strOrNull(updaterModAssetRelPath));
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceSetup fromJson(JsonValue val) {
            if (!(val instanceof JsonValue.JsonObject obj)) {
                return DEFAULT;
            }
            return new WorkspaceSetup(
                    optStr(obj, "public_base_url", null),
                    optBool(obj, "allow_offline_fallback", true),
                    optStr(obj, "modrinth_mirror_host", null),
                    optBool(obj, "modrinth_rewrite_downloads", false),
                    optStr(obj, "updater_mod_asset_rel_path", null)
            );
        }
    }

    public record PackMetadata(
            String name,
            String packId,
            String version,
            String channel,
            String mcVersion,
            ModLoaderType loaderType,
            String loaderVersion,
            Integer javaMajor,
            String maintainer,
            Map<String, String> announcementTitle,
            Map<String, String> announcementBody
    ) {
        public static final PackMetadata DEFAULT = new PackMetadata(
                "My Modpack",
                null,
                "1.0.0",
                "stable",
                "1.21.1",
                ModLoaderType.NEOFORGE,
                "21.1.264",
                null,
                "",
                Map.of(),
                Map.of()
        );

        /**
         * Backward-compatible 9-argument NeoForge constructor preserved for existing callers and tests.
         */
        public PackMetadata(
                String name,
                String packId,
                String version,
                String channel,
                String mcVersion,
                String neoforgeVersion,
                String maintainer,
                Map<String, String> announcementTitle,
                Map<String, String> announcementBody
        ) {
            this(
                    name,
                    packId,
                    version,
                    channel,
                    mcVersion,
                    ModLoaderType.NEOFORGE,
                    (neoforgeVersion == null || neoforgeVersion.isBlank()) ? "21.1.264" : neoforgeVersion.trim(),
                    null,
                    maintainer,
                    announcementTitle,
                    announcementBody
            );
        }

        public PackMetadata {
            name = (name == null || name.isBlank()) ? "My Modpack" : name.trim();
            packId = (packId == null || packId.isBlank()) ? null : packId.trim();
            version = (version == null || version.isBlank()) ? "1.0.0" : version.trim();
            channel = (channel == null || channel.isBlank()) ? "stable" : channel.trim();
            mcVersion = (mcVersion == null || mcVersion.isBlank()) ? "1.21.1" : mcVersion.trim();
            loaderType = (loaderType == null || loaderType == ModLoaderType.UNKNOWN)
                    ? ModLoaderType.NEOFORGE
                    : loaderType;
            if (loaderType == ModLoaderType.VANILLA) {
                loaderVersion = "";
            } else {
                loaderVersion = (loaderVersion == null || loaderVersion.isBlank())
                        ? (loaderType == ModLoaderType.NEOFORGE ? "21.1.264" : "")
                        : loaderVersion.trim();
            }
            if (javaMajor != null && (javaMajor <= 0 || javaMajor > 999)) {
                throw new IllegalArgumentException("java_major must be between 1 and 999, got " + javaMajor);
            }
            maintainer = maintainer != null ? maintainer.trim() : "";
            announcementTitle = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNullElse(announcementTitle, Map.of())));
            announcementBody = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNullElse(announcementBody, Map.of())));
        }

        /**
         * Backward-compatible NeoForge version accessor (returns {@link #loaderVersion()} for NeoForge, else {@code ""}).
         */
        public String neoforgeVersion() {
            return loaderType == ModLoaderType.NEOFORGE ? loaderVersion : "";
        }

        public LoaderSpec toLoaderSpec() {
            return new LoaderSpec(loaderType, loaderVersion);
        }

        public int effectiveJavaMajor() {
            return javaMajor != null ? javaMajor : EnvironmentSpec.inferDefaultJavaMajor(mcVersion);
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("name", new JsonValue.JsonString(name));
            m.put("pack_id", strOrNull(packId));
            m.put("version", new JsonValue.JsonString(version));
            m.put("channel", new JsonValue.JsonString(channel));
            m.put("mc_version", new JsonValue.JsonString(mcVersion));
            m.put("minecraft_version", new JsonValue.JsonString(mcVersion));
            m.put("loader", toLoaderSpec().toJsonObject());
            if (loaderType == ModLoaderType.NEOFORGE) {
                m.put("neoforge_version", new JsonValue.JsonString(loaderVersion));
            }
            if (javaMajor != null) {
                m.put("java_major", JsonValue.JsonNumber.of(javaMajor));
            }
            m.put("maintainer", new JsonValue.JsonString(maintainer));
            Map<String, JsonValue> ann = new LinkedHashMap<>();
            ann.put("title", stringMapJson(announcementTitle));
            ann.put("body", stringMapJson(announcementBody));
            m.put("announcement", new JsonValue.JsonObject(ann));
            return new JsonValue.JsonObject(m);
        }

        public static PackMetadata fromJson(JsonValue val) {
            if (!(val instanceof JsonValue.JsonObject obj)) {
                return DEFAULT;
            }
            Map<String, String> titles = Map.of();
            Map<String, String> bodies = Map.of();
            if (obj.get("announcement") instanceof JsonValue.JsonObject ann) {
                titles = readStringMap(ann.get("title"));
                bodies = readStringMap(ann.get("body"));
            }
            String mc = optStr(obj, "minecraft_version", null);
            if (mc == null || mc.isBlank()) {
                mc = optStr(obj, "mc_version", "1.21.1");
            }
            ModLoaderType lType = ModLoaderType.NEOFORGE;
            String lVer = optStr(obj, "neoforge_version", "21.1.264");
            if (obj.get("loader") instanceof JsonValue.JsonObject loaderObj) {
                String rawType = optStr(loaderObj, "type", null);
                if (rawType != null && !rawType.isBlank()) {
                    lType = ModLoaderType.parseDeclared(rawType);
                }
                lVer = optStr(loaderObj, "version", "");
            }
            Integer javaMaj = null;
            JsonValue jmVal = obj.get("java_major");
            if (jmVal instanceof JsonValue.JsonNumber n && n.isInteger()) {
                try {
                    int parsed = n.asIntExact();
                    if (parsed > 0 && parsed <= 999) {
                        javaMaj = parsed;
                    }
                } catch (NumberFormatException ignored) {
                }
            }
            return new PackMetadata(
                    optStr(obj, "name", "My Modpack"),
                    optStr(obj, "pack_id", null),
                    optStr(obj, "version", "1.0.0"),
                    optStr(obj, "channel", "stable"),
                    mc,
                    lType,
                    lVer,
                    javaMaj,
                    optStr(obj, "maintainer", ""),
                    titles,
                    bodies
            );
        }
    }

    public record WorkspaceMod(
            String id,
            String modId,
            String displayName,
            String version,
            String filename,
            ModSide side,
            ContentSourceType sourceType,
            String assetRelPath,
            String sha256,
            String sha512,
            long sizeBytes,
            String optionalGroupId,
            boolean serverOnlyDetected,
            ModrinthRef modrinth,
            boolean optional,
            boolean optionalDefaultEnabled,
            ApplyMode optionalApplyMode,
            List<String> optionalRequires,
            List<String> optionalConflicts,
            ModLoaderType loaderType,
            String sourceDescriptorPath
    ) {
        public WorkspaceMod(
                String id,
                String modId,
                String displayName,
                String version,
                String filename,
                ModSide side,
                ContentSourceType sourceType,
                String assetRelPath,
                String sha256,
                String sha512,
                long sizeBytes,
                String optionalGroupId,
                boolean serverOnlyDetected,
                ModrinthRef modrinth,
                boolean optional,
                boolean optionalDefaultEnabled,
                ApplyMode optionalApplyMode,
                List<String> optionalRequires,
                List<String> optionalConflicts
        ) {
            this(
                    id, modId, displayName, version, filename, side, sourceType,
                    assetRelPath, sha256, sha512, sizeBytes, optionalGroupId, serverOnlyDetected, modrinth,
                    optional, optionalDefaultEnabled, optionalApplyMode, optionalRequires, optionalConflicts,
                    ModLoaderType.UNKNOWN, null
            );
        }

        public WorkspaceMod(
                String id,
                String modId,
                String displayName,
                String version,
                String filename,
                ModSide side,
                ContentSourceType sourceType,
                String assetRelPath,
                String sha256,
                String sha512,
                long sizeBytes,
                String optionalGroupId,
                boolean serverOnlyDetected,
                ModrinthRef modrinth
        ) {
            this(
                    id, modId, displayName, version, filename, side, sourceType,
                    assetRelPath, sha256, sha512, sizeBytes, optionalGroupId, serverOnlyDetected, modrinth,
                    optionalGroupId != null && !optionalGroupId.isBlank(),
                    false,
                    ApplyMode.RESTART,
                    List.of(),
                    List.of(),
                    ModLoaderType.UNKNOWN,
                    null
            );
        }

        public WorkspaceMod {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(filename, "filename");
            modId = (modId == null || modId.isBlank()) ? id : modId.trim().toLowerCase(Locale.ROOT);
            displayName = (displayName == null || displayName.isBlank()) ? filename : displayName.trim();
            version = version != null ? version.trim() : "";
            side = side != null ? side : ModSide.BOTH;
            sourceType = sourceType != null ? sourceType : ContentSourceType.LOCAL;
            optionalGroupId = (optionalGroupId == null || optionalGroupId.isBlank()) ? null : optionalGroupId.trim();
            optional = optional || optionalGroupId != null;
            optionalApplyMode = optionalApplyMode != null ? optionalApplyMode : ApplyMode.RESTART;
            optionalRequires = List.copyOf(Objects.requireNonNullElse(optionalRequires, List.of()));
            optionalConflicts = List.copyOf(Objects.requireNonNullElse(optionalConflicts, List.of()));
            loaderType = loaderType != null ? loaderType : ModLoaderType.UNKNOWN;
            sourceDescriptorPath = (sourceDescriptorPath == null || sourceDescriptorPath.isBlank()) ? null : sourceDescriptorPath.trim();
        }

        public boolean isOptional() {
            return optional || optionalGroupId != null;
        }

        public WorkspaceMod withOptionalGroupId(String nextGroupId) {
            String clean = (nextGroupId == null || nextGroupId.isBlank()) ? null : nextGroupId.trim();
            return new WorkspaceMod(
                    id, modId, displayName, version, filename, side, sourceType,
                    assetRelPath, sha256, sha512, sizeBytes, clean, serverOnlyDetected, modrinth,
                    clean != null, optionalDefaultEnabled, optionalApplyMode, optionalRequires, optionalConflicts,
                    loaderType, sourceDescriptorPath
            );
        }

        public WorkspaceMod withOptionalSettings(
                String nextDisplayName,
                boolean nextOptional,
                boolean nextDefaultEnabled,
                ApplyMode nextApplyMode,
                String nextGroupId,
                List<String> nextRequires,
                List<String> nextConflicts
        ) {
            String cleanGroup = nextOptional
                    ? ((nextGroupId == null || nextGroupId.isBlank()) ? null : nextGroupId.trim())
                    : null;
            return new WorkspaceMod(
                    id, modId,
                    (nextDisplayName == null || nextDisplayName.isBlank()) ? displayName : nextDisplayName.trim(),
                    version, filename, side, sourceType,
                    assetRelPath, sha256, sha512, sizeBytes,
                    cleanGroup, serverOnlyDetected, modrinth,
                    nextOptional,
                    nextOptional && nextDefaultEnabled,
                    nextApplyMode != null ? nextApplyMode : optionalApplyMode,
                    nextRequires != null ? nextRequires : optionalRequires,
                    nextConflicts != null ? nextConflicts : optionalConflicts,
                    loaderType,
                    sourceDescriptorPath
            );
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("id", new JsonValue.JsonString(id));
            m.put("mod_id", new JsonValue.JsonString(modId));
            m.put("display_name", new JsonValue.JsonString(displayName));
            m.put("version", new JsonValue.JsonString(version));
            m.put("filename", new JsonValue.JsonString(filename));
            m.put("side", new JsonValue.JsonString(sideToString(side)));
            m.put("source_type", new JsonValue.JsonString(sourceType.name()));
            m.put("asset_rel_path", strOrNull(assetRelPath));
            m.put("sha256", strOrNull(sha256));
            m.put("sha512", strOrNull(sha512));
            m.put("size_bytes", JsonValue.JsonNumber.of(sizeBytes));
            m.put("optional_group_id", strOrNull(optionalGroupId));
            m.put("optional", new JsonValue.JsonBoolean(isOptional()));
            m.put("optional_default_enabled", new JsonValue.JsonBoolean(optionalDefaultEnabled));
            m.put("optional_apply_mode", new JsonValue.JsonString(optionalApplyMode.jsonValue()));
            if (!optionalRequires.isEmpty()) {
                m.put("optional_requires", stringListJson(optionalRequires));
            }
            if (!optionalConflicts.isEmpty()) {
                m.put("optional_conflicts", stringListJson(optionalConflicts));
            }
            m.put("server_only_detected", new JsonValue.JsonBoolean(serverOnlyDetected));
            m.put("modrinth", modrinth != null ? modrinth.toJson() : JsonValue.JsonNull.INSTANCE);
            m.put("loader_type", new JsonValue.JsonString(loaderType.jsonValue()));
            m.put("source_descriptor_path", strOrNull(sourceDescriptorPath));
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceMod fromJson(JsonValue.JsonObject obj) {
            String groupId = optStr(obj, "optional_group_id", null);
            boolean opt = optBool(obj, "optional", groupId != null);
            ApplyMode mode = ApplyMode.parse(optStr(obj, "optional_apply_mode", "restart"));
            return new WorkspaceMod(
                    reqStr(obj, "id"),
                    optStr(obj, "mod_id", null),
                    optStr(obj, "display_name", null),
                    optStr(obj, "version", ""),
                    reqStr(obj, "filename"),
                    ModSide.parse(optStr(obj, "side", "both")),
                    ContentSourceType.parse(optStr(obj, "source_type", "LOCAL")),
                    optStr(obj, "asset_rel_path", null),
                    optStr(obj, "sha256", null),
                    optStr(obj, "sha512", null),
                    optLong(obj, "size_bytes", -1L),
                    groupId,
                    optBool(obj, "server_only_detected", false),
                    ModrinthRef.fromJson(obj.get("modrinth")),
                    opt,
                    optBool(obj, "optional_default_enabled", false),
                    mode,
                    readStringList(obj.get("optional_requires")),
                    readStringList(obj.get("optional_conflicts")),
                    ModLoaderType.parse(optStr(obj, "loader_type", "unknown")),
                    optStr(obj, "source_descriptor_path", null)
            );
        }
    }

    public record WorkspaceConfigEntry(
            String relativePath,
            ConfigSyncStrategy strategy,
            String linkedModId,
            boolean manuallyBound,
            boolean manuallyUnignored,
            String deliveryChannel,
            String assetRelPath,
            String sha256,
            long sizeBytes
    ) {
        public WorkspaceConfigEntry {
            Objects.requireNonNull(relativePath, "relativePath");
            strategy = strategy != null ? strategy : ConfigSyncStrategy.PRESERVE;
            linkedModId = (linkedModId == null || linkedModId.isBlank()) ? null : linkedModId.trim();
            deliveryChannel = (deliveryChannel == null || deliveryChannel.isBlank())
                    ? WorkspaceIgnoreRules.resolveDeliveryChannel(relativePath)
                    : deliveryChannel.trim();
        }

        public WorkspaceConfigEntry withStrategy(ConfigSyncStrategy nextStrategy) {
            return new WorkspaceConfigEntry(
                    relativePath, nextStrategy, linkedModId, manuallyBound,
                    manuallyUnignored, deliveryChannel, assetRelPath, sha256, sizeBytes
            );
        }

        public WorkspaceConfigEntry withLink(String nextModId, boolean manual) {
            return new WorkspaceConfigEntry(
                    relativePath, strategy, nextModId, manual,
                    manuallyUnignored, deliveryChannel, assetRelPath, sha256, sizeBytes
            );
        }

        public WorkspaceConfigEntry withManuallyUnignored(boolean flag, ConfigSyncStrategy nextStrategy) {
            return new WorkspaceConfigEntry(
                    relativePath, nextStrategy, linkedModId, manuallyBound,
                    flag, deliveryChannel, assetRelPath, sha256, sizeBytes
            );
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("relative_path", new JsonValue.JsonString(relativePath));
            m.put("strategy", new JsonValue.JsonString(strategy.name()));
            m.put("linked_mod_id", strOrNull(linkedModId));
            m.put("manually_bound", new JsonValue.JsonBoolean(manuallyBound));
            m.put("manually_unignored", new JsonValue.JsonBoolean(manuallyUnignored));
            m.put("delivery_channel", new JsonValue.JsonString(deliveryChannel));
            m.put("asset_rel_path", strOrNull(assetRelPath));
            m.put("sha256", strOrNull(sha256));
            m.put("size_bytes", JsonValue.JsonNumber.of(sizeBytes));
            RewrittenConfigAdvisor.check(relativePath).ifPresent(hint -> {
                Map<String, JsonValue> w = new LinkedHashMap<>();
                w.put("mod_family", new JsonValue.JsonString(hint.modFamily()));
                w.put("reason_zh", new JsonValue.JsonString(hint.reasonZh()));
                w.put("reason_en", new JsonValue.JsonString(hint.reasonEn()));
                m.put("rewrite_risk_warning", new JsonValue.JsonObject(w));
            });
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceConfigEntry fromJson(JsonValue.JsonObject obj) {
            return new WorkspaceConfigEntry(
                    reqStr(obj, "relative_path"),
                    ConfigSyncStrategy.parse(optStr(obj, "strategy", "PRESERVE")),
                    optStr(obj, "linked_mod_id", null),
                    optBool(obj, "manually_bound", false),
                    optBool(obj, "manually_unignored", false),
                    optStr(obj, "delivery_channel", null),
                    optStr(obj, "asset_rel_path", null),
                    optStr(obj, "sha256", null),
                    optLong(obj, "size_bytes", 0L)
            );
        }
    }

    public record WorkspaceOptionalGroup(
            String id,
            Map<String, String> name,
            Map<String, String> description,
            boolean defaultEnabled,
            ApplyMode applyMode,
            List<String> requires,
            List<String> conflicts
    ) {
        public WorkspaceOptionalGroup {
            Objects.requireNonNull(id, "id");
            name = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNullElse(name, Map.of())));
            description = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNullElse(description, Map.of())));
            applyMode = applyMode != null ? applyMode : ApplyMode.RESTART;
            requires = List.copyOf(Objects.requireNonNullElse(requires, List.of()));
            conflicts = List.copyOf(Objects.requireNonNullElse(conflicts, List.of()));
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("id", new JsonValue.JsonString(id));
            m.put("name", stringMapJson(name));
            m.put("description", stringMapJson(description));
            m.put("default_enabled", new JsonValue.JsonBoolean(defaultEnabled));
            m.put("apply_mode", new JsonValue.JsonString(applyMode.jsonValue()));
            m.put("requires", stringListJson(requires));
            m.put("conflicts", stringListJson(conflicts));
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceOptionalGroup fromJson(JsonValue.JsonObject obj) {
            String modeRaw = optStr(obj, "apply_mode", "restart");
            return new WorkspaceOptionalGroup(
                    reqStr(obj, "id"),
                    readStringMap(obj.get("name")),
                    readStringMap(obj.get("description")),
                    optBool(obj, "default_enabled", false),
                    ApplyMode.parse(modeRaw),
                    readStringList(obj.get("requires")),
                    readStringList(obj.get("conflicts"))
            );
        }
    }

    public record WorkspaceExtraItem(
            String id,
            ExtraItemCategory category,
            String targetRelPath,
            String filename,
            ContentSourceType sourceType,
            String assetRelPath,
            String sha256,
            String sha512,
            long sizeBytes,
            String optionalGroupId,
            ModrinthRef modrinth,
            String displayName,
            boolean optional,
            boolean optionalDefaultEnabled,
            ApplyMode optionalApplyMode,
            String archiveFormat,
            String worldFolderName,
            List<String> optionalRequires,
            List<String> optionalConflicts
    ) {
        public WorkspaceExtraItem(
                String id,
                ExtraItemCategory category,
                String targetRelPath,
                String filename,
                ContentSourceType sourceType,
                String assetRelPath,
                String sha256,
                String sha512,
                long sizeBytes,
                String optionalGroupId,
                ModrinthRef modrinth
        ) {
            this(
                    id, category, targetRelPath, filename, sourceType, assetRelPath,
                    sha256, sha512, sizeBytes, optionalGroupId, modrinth,
                    filename,
                    (optionalGroupId != null && !optionalGroupId.isBlank()) || category == ExtraItemCategory.SAVES,
                    false,
                    category != null ? category.toOptionalCategory().defaultApplyMode() : ApplyMode.RELOAD_RESOURCES,
                    category == ExtraItemCategory.SAVES ? "zip_dir" : "raw",
                    null,
                    List.of(),
                    List.of()
            );
        }

        public WorkspaceExtraItem {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(category, "category");
            Objects.requireNonNull(targetRelPath, "targetRelPath");
            Objects.requireNonNull(filename, "filename");
            sourceType = sourceType != null ? sourceType : ContentSourceType.LOCAL;
            optionalGroupId = (optionalGroupId == null || optionalGroupId.isBlank()) ? null : optionalGroupId.trim();
            displayName = (displayName == null || displayName.isBlank()) ? filename : displayName.trim();
            optional = optional || optionalGroupId != null || category == ExtraItemCategory.SAVES;
            optionalApplyMode = optionalApplyMode != null
                    ? optionalApplyMode
                    : category.toOptionalCategory().defaultApplyMode();
            archiveFormat = (archiveFormat == null || archiveFormat.isBlank())
                    ? (category == ExtraItemCategory.SAVES ? "zip_dir" : "raw")
                    : archiveFormat.trim().toLowerCase(Locale.ROOT);
            worldFolderName = (worldFolderName == null || worldFolderName.isBlank()) ? null : worldFolderName.trim();
            optionalRequires = List.copyOf(Objects.requireNonNullElse(optionalRequires, List.of()));
            optionalConflicts = List.copyOf(Objects.requireNonNullElse(optionalConflicts, List.of()));
        }

        public boolean isOptional() {
            return optional || optionalGroupId != null || category == ExtraItemCategory.SAVES;
        }

        public String effectiveWorldFolderName() {
            if (worldFolderName != null && !worldFolderName.isBlank()) {
                return worldFolderName;
            }
            if (targetRelPath.toLowerCase(Locale.ROOT).startsWith("saves/")) {
                return targetRelPath.substring("saves/".length());
            }
            return filename.endsWith(".zip") ? filename.substring(0, filename.length() - 4) : filename;
        }

        public WorkspaceExtraItem withOptionalSettings(
                String nextDisplayName,
                boolean nextDefaultEnabled,
                ApplyMode nextApplyMode,
                String nextGroupId,
                List<String> nextRequires,
                List<String> nextConflicts,
                String nextWorldFolderName
        ) {
            String effWorld = worldFolderName;
            String effTarget = targetRelPath;
            if (category == ExtraItemCategory.SAVES && nextWorldFolderName != null && !nextWorldFolderName.isBlank()) {
                effWorld = nextWorldFolderName.trim();
                effTarget = "saves/" + effWorld;
            }
            return new WorkspaceExtraItem(
                    id, category, effTarget, filename, sourceType, assetRelPath,
                    sha256, sha512, sizeBytes,
                    (nextGroupId == null || nextGroupId.isBlank()) ? null : nextGroupId.trim(),
                    modrinth,
                    (nextDisplayName == null || nextDisplayName.isBlank()) ? displayName : nextDisplayName.trim(),
                    true,
                    nextDefaultEnabled,
                    nextApplyMode != null ? nextApplyMode : optionalApplyMode,
                    archiveFormat,
                    effWorld,
                    nextRequires != null ? nextRequires : optionalRequires,
                    nextConflicts != null ? nextConflicts : optionalConflicts
            );
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("id", new JsonValue.JsonString(id));
            m.put("category", new JsonValue.JsonString(category.name()));
            m.put("display_name", new JsonValue.JsonString(displayName));
            m.put("target_rel_path", new JsonValue.JsonString(targetRelPath));
            m.put("filename", new JsonValue.JsonString(filename));
            m.put("source_type", new JsonValue.JsonString(sourceType.name()));
            m.put("asset_rel_path", strOrNull(assetRelPath));
            m.put("sha256", strOrNull(sha256));
            m.put("sha512", strOrNull(sha512));
            m.put("size_bytes", JsonValue.JsonNumber.of(sizeBytes));
            m.put("optional_group_id", strOrNull(optionalGroupId));
            m.put("optional", new JsonValue.JsonBoolean(isOptional()));
            m.put("optional_default_enabled", new JsonValue.JsonBoolean(optionalDefaultEnabled));
            m.put("optional_apply_mode", new JsonValue.JsonString(optionalApplyMode.jsonValue()));
            m.put("archive_format", new JsonValue.JsonString(archiveFormat));
            if (worldFolderName != null) {
                m.put("world_folder_name", new JsonValue.JsonString(worldFolderName));
            }
            if (!optionalRequires.isEmpty()) {
                m.put("optional_requires", stringListJson(optionalRequires));
            }
            if (!optionalConflicts.isEmpty()) {
                m.put("optional_conflicts", stringListJson(optionalConflicts));
            }
            m.put("modrinth", modrinth != null ? modrinth.toJson() : JsonValue.JsonNull.INSTANCE);
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceExtraItem fromJson(JsonValue.JsonObject obj) {
            ExtraItemCategory cat = ExtraItemCategory.parse(reqStr(obj, "category"));
            String groupId = optStr(obj, "optional_group_id", null);
            boolean opt = optBool(obj, "optional", groupId != null || cat == ExtraItemCategory.SAVES);
            String defaultMode = cat.toOptionalCategory().defaultApplyMode().jsonValue();
            return new WorkspaceExtraItem(
                    reqStr(obj, "id"),
                    cat,
                    reqStr(obj, "target_rel_path"),
                    reqStr(obj, "filename"),
                    ContentSourceType.parse(optStr(obj, "source_type", "LOCAL")),
                    optStr(obj, "asset_rel_path", null),
                    optStr(obj, "sha256", null),
                    optStr(obj, "sha512", null),
                    optLong(obj, "size_bytes", -1L),
                    groupId,
                    ModrinthRef.fromJson(obj.get("modrinth")),
                    optStr(obj, "display_name", null),
                    opt,
                    optBool(obj, "optional_default_enabled", false),
                    ApplyMode.parse(optStr(obj, "optional_apply_mode", defaultMode)),
                    optStr(obj, "archive_format", cat == ExtraItemCategory.SAVES ? "zip_dir" : "raw"),
                    optStr(obj, "world_folder_name", null),
                    readStringList(obj.get("optional_requires")),
                    readStringList(obj.get("optional_conflicts"))
            );
        }
    }

    public record DenseDirectoryEntry(
            String dirName,
            int fileCount,
            long totalBytes,
            boolean packAsArchive,
            String archiveRelPath,
            String extractDir,
            String assetRelPath
    ) {
        public DenseDirectoryEntry {
            Objects.requireNonNull(dirName, "dirName");
            archiveRelPath = (archiveRelPath == null || archiveRelPath.isBlank())
                    ? ("config/" + dirName + ".zip") : archiveRelPath;
            extractDir = (extractDir == null || extractDir.isBlank()) ? dirName : extractDir;
        }

        public DenseDirectoryEntry withPackAsArchive(boolean pack) {
            return new DenseDirectoryEntry(dirName, fileCount, totalBytes, pack, archiveRelPath, extractDir, assetRelPath);
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("dir_name", new JsonValue.JsonString(dirName));
            m.put("file_count", JsonValue.JsonNumber.of(fileCount));
            m.put("total_bytes", JsonValue.JsonNumber.of(totalBytes));
            m.put("pack_as_archive", new JsonValue.JsonBoolean(packAsArchive));
            m.put("archive_rel_path", new JsonValue.JsonString(archiveRelPath));
            m.put("extract_dir", new JsonValue.JsonString(extractDir));
            m.put("asset_rel_path", strOrNull(assetRelPath));
            return new JsonValue.JsonObject(m);
        }

        public static DenseDirectoryEntry fromJson(JsonValue.JsonObject obj) {
            return new DenseDirectoryEntry(
                    reqStr(obj, "dir_name"),
                    (int) optLong(obj, "file_count", 0L),
                    optLong(obj, "total_bytes", 0L),
                    optBool(obj, "pack_as_archive", true),
                    optStr(obj, "archive_rel_path", null),
                    optStr(obj, "extract_dir", null),
                    optStr(obj, "asset_rel_path", null)
            );
        }
    }

    public record WorkspaceIgnores(
            List<String> unignoredPaths,
            List<String> customPatterns
    ) {
        public static final WorkspaceIgnores EMPTY = new WorkspaceIgnores(List.of(), List.of());

        public WorkspaceIgnores {
            unignoredPaths = List.copyOf(Objects.requireNonNullElse(unignoredPaths, List.of()));
            customPatterns = List.copyOf(Objects.requireNonNullElse(customPatterns, List.of()));
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("unignored_paths", stringListJson(unignoredPaths));
            m.put("custom_patterns", stringListJson(customPatterns));
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceIgnores fromJson(JsonValue val) {
            if (!(val instanceof JsonValue.JsonObject obj)) {
                return EMPTY;
            }
            return new WorkspaceIgnores(
                    readStringList(obj.get("unignored_paths")),
                    readStringList(obj.get("custom_patterns"))
            );
        }
    }

    public record WorkspaceAgreement(
            boolean enabled,
            String version,
            Map<String, String> title,
            String termsZh,
            String termsEn,
            String privacyZh,
            String privacyEn
    ) {
        public static final WorkspaceAgreement EMPTY = new WorkspaceAgreement(
                false, "1.0", Map.of(), "", "", "", ""
        );

        public WorkspaceAgreement {
            version = (version == null || version.isBlank()) ? "1.0" : version.trim();
            title = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNullElse(title, Map.of())));
            termsZh = termsZh != null ? termsZh : "";
            termsEn = termsEn != null ? termsEn : "";
            privacyZh = privacyZh != null ? privacyZh : "";
            privacyEn = privacyEn != null ? privacyEn : "";
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("enabled", new JsonValue.JsonBoolean(enabled));
            m.put("version", new JsonValue.JsonString(version));
            m.put("title", stringMapJson(title));
            m.put("terms_zh", new JsonValue.JsonString(termsZh));
            m.put("terms_en", new JsonValue.JsonString(termsEn));
            m.put("privacy_zh", new JsonValue.JsonString(privacyZh));
            m.put("privacy_en", new JsonValue.JsonString(privacyEn));
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceAgreement fromJson(JsonValue val) {
            if (!(val instanceof JsonValue.JsonObject obj)) {
                return EMPTY;
            }
            return new WorkspaceAgreement(
                    optBool(obj, "enabled", false),
                    optStr(obj, "version", "1.0"),
                    readStringMap(obj.get("title")),
                    optStr(obj, "terms_zh", ""),
                    optStr(obj, "terms_en", ""),
                    optStr(obj, "privacy_zh", ""),
                    optStr(obj, "privacy_en", "")
            );
        }
    }

    public record WorkspaceBranding(
            String themeAccent,
            String logoAssetRelPath,
            String iconAssetRelPath,
            BackgroundMode backgroundMode,
            List<String> slideshowImages,
            int slideshowIntervalSeconds,
            int slideshowFadeMs,
            JsonValue.JsonObject ffmpegConfig,
            String webMode,
            String webEntry,
            String webRemoteUrl,
            boolean webMuted,
            int webFpsLimit,
            JsonValue.JsonObject mcefRuntimeConfig,
            WorkspaceAgreement agreement
    ) {
        public static final WorkspaceBranding DEFAULT = new WorkspaceBranding(
                "#5B9BD5", null, null, BackgroundMode.SLIDESHOW,
                List.of(), 8, 600,
                new JsonValue.JsonObject(Map.of()),
                "local_html", null, null, true, 30,
                new JsonValue.JsonObject(Map.of()),
                WorkspaceAgreement.EMPTY
        );

        public WorkspaceBranding {
            themeAccent = (themeAccent == null || themeAccent.isBlank()) ? "#5B9BD5" : themeAccent.trim();
            backgroundMode = backgroundMode != null ? backgroundMode : BackgroundMode.SLIDESHOW;
            slideshowImages = List.copyOf(Objects.requireNonNullElse(slideshowImages, List.of()));
            if (slideshowIntervalSeconds < 2 || slideshowIntervalSeconds > 300) {
                slideshowIntervalSeconds = 8;
            }
            if (slideshowFadeMs < 0 || slideshowFadeMs > 5000) {
                slideshowFadeMs = 600;
            }
            ffmpegConfig = ffmpegConfig != null ? ffmpegConfig : new JsonValue.JsonObject(Map.of());
            webMode = (webMode == null || webMode.isBlank()) ? "local_html" : webMode.trim().toLowerCase(Locale.ROOT);
            if (webFpsLimit < 5 || webFpsLimit > 60) {
                webFpsLimit = 30;
            }
            mcefRuntimeConfig = mcefRuntimeConfig != null ? mcefRuntimeConfig : new JsonValue.JsonObject(Map.of());
            agreement = agreement != null ? agreement : WorkspaceAgreement.EMPTY;
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("theme_accent", new JsonValue.JsonString(themeAccent));
            m.put("logo_asset_rel_path", strOrNull(logoAssetRelPath));
            m.put("icon_asset_rel_path", strOrNull(iconAssetRelPath));
            m.put("background_mode", new JsonValue.JsonString(backgroundMode.name()));

            Map<String, JsonValue> ss = new LinkedHashMap<>();
            ss.put("images", stringListJson(slideshowImages));
            ss.put("interval_seconds", JsonValue.JsonNumber.of(slideshowIntervalSeconds));
            ss.put("fade_ms", JsonValue.JsonNumber.of(slideshowFadeMs));
            m.put("slideshow", new JsonValue.JsonObject(ss));

            Map<String, JsonValue> vid = new LinkedHashMap<>();
            vid.put("ffmpeg", ffmpegConfig);
            m.put("video", new JsonValue.JsonObject(vid));

            Map<String, JsonValue> web = new LinkedHashMap<>();
            web.put("mode", new JsonValue.JsonString(webMode));
            web.put("entry", strOrNull(webEntry));
            web.put("remote_url", strOrNull(webRemoteUrl));
            web.put("muted", new JsonValue.JsonBoolean(webMuted));
            web.put("fps_limit", JsonValue.JsonNumber.of(webFpsLimit));
            web.put("mcef_runtime", mcefRuntimeConfig);
            m.put("web", new JsonValue.JsonObject(web));

            m.put("agreement", agreement.toJson());
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceBranding fromJson(JsonValue val) {
            if (!(val instanceof JsonValue.JsonObject obj)) {
                return DEFAULT;
            }
            List<String> ssImages = List.of();
            int ssInterval = 8;
            int ssFade = 600;
            if (obj.get("slideshow") instanceof JsonValue.JsonObject ss) {
                ssImages = readStringList(ss.get("images"));
                ssInterval = (int) optLong(ss, "interval_seconds", 8L);
                ssFade = (int) optLong(ss, "fade_ms", 600L);
            }
            JsonValue.JsonObject ffmpeg = new JsonValue.JsonObject(Map.of());
            if (obj.get("video") instanceof JsonValue.JsonObject vid
                    && vid.get("ffmpeg") instanceof JsonValue.JsonObject ff) {
                ffmpeg = ff;
            }
            String webMode = "local_html";
            String webEntry = null;
            String webRemoteUrl = null;
            boolean webMuted = true;
            int webFps = 30;
            JsonValue.JsonObject mcef = new JsonValue.JsonObject(Map.of());
            if (obj.get("web") instanceof JsonValue.JsonObject web) {
                webMode = optStr(web, "mode", "local_html");
                webEntry = optStr(web, "entry", null);
                webRemoteUrl = optStr(web, "remote_url", null);
                webMuted = optBool(web, "muted", true);
                webFps = (int) optLong(web, "fps_limit", 30L);
                if (web.get("mcef_runtime") instanceof JsonValue.JsonObject mr) {
                    mcef = mr;
                }
            }
            return new WorkspaceBranding(
                    optStr(obj, "theme_accent", "#5B9BD5"),
                    optStr(obj, "logo_asset_rel_path", null),
                    optStr(obj, "icon_asset_rel_path", null),
                    BackgroundMode.parse(optStr(obj, "background_mode", "SLIDESHOW")),
                    ssImages,
                    ssInterval,
                    ssFade,
                    ffmpeg,
                    webMode,
                    webEntry,
                    webRemoteUrl,
                    webMuted,
                    webFps,
                    mcef,
                    WorkspaceAgreement.fromJson(obj.get("agreement"))
            );
        }
    }

    public record WorkspaceLauncherLink(
            String id,
            String label,
            String url
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("id", new JsonValue.JsonString(id));
            m.put("label", new JsonValue.JsonString(label));
            m.put("url", new JsonValue.JsonString(url));
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceLauncherLink fromJson(JsonValue val) {
            if (!(val instanceof JsonValue.JsonObject obj)) {
                throw new IllegalArgumentException("Launcher link must be an object");
            }
            return new WorkspaceLauncherLink(
                    reqStr(obj, "id").trim(),
                    reqStr(obj, "label").trim(),
                    reqStr(obj, "url").trim()
            );
        }
    }

    public record WorkspaceLauncherBanner(
            String id,
            String title,
            String subtitle,
            String imageUrl,
            String linkUrl
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("id", new JsonValue.JsonString(id));
            m.put("title", new JsonValue.JsonString(title));
            m.put("subtitle", strOrNull(subtitle));
            m.put("image_url", new JsonValue.JsonString(imageUrl));
            m.put("link_url", strOrNull(linkUrl));
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceLauncherBanner fromJson(JsonValue val) {
            if (!(val instanceof JsonValue.JsonObject obj)) {
                throw new IllegalArgumentException("Launcher banner must be an object");
            }
            return new WorkspaceLauncherBanner(
                    reqStr(obj, "id").trim(),
                    reqStr(obj, "title").trim(),
                    optStr(obj, "subtitle", ""),
                    reqStr(obj, "image_url").trim(),
                    optStr(obj, "link_url", null)
            );
        }
    }

    public record WorkspaceLauncherProfile(
            String id,
            String name,
            String channel,
            String releaseUrl,
            String verifyUrl,
            GameEndpoint gameEndpoint,
            String mcVersion,
            ModLoaderType loaderType,
            String loaderVersion,
            Integer javaMajor,
            boolean defaultProfile
    ) {
        public WorkspaceLauncherProfile {
            id = id != null ? id.trim() : "";
            name = (name == null || name.isBlank()) ? id : name.trim();
            channel = (channel == null || channel.isBlank()) ? "stable" : channel.trim();
            releaseUrl = releaseUrl != null ? releaseUrl.trim() : "";
            verifyUrl = (verifyUrl == null || verifyUrl.isBlank()) ? null : verifyUrl.trim();
            mcVersion = (mcVersion == null || mcVersion.isBlank()) ? null : mcVersion.trim();
            loaderVersion = (loaderVersion == null || loaderVersion.isBlank()) ? null : loaderVersion.trim();
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("id", new JsonValue.JsonString(id));
            m.put("name", new JsonValue.JsonString(name));
            m.put("channel", new JsonValue.JsonString(channel));
            m.put("release_url", new JsonValue.JsonString(releaseUrl));
            m.put("verify_url", strOrNull(verifyUrl));
            m.put("game_endpoint", gameEndpoint != null ? gameEndpoint.toJsonObject() : JsonValue.JsonNull.INSTANCE);
            m.put("minecraft_version", strOrNull(mcVersion));
            if (loaderType != null && loaderType != ModLoaderType.UNKNOWN) {
                m.put("loader", new LoaderSpec(loaderType, loaderVersion != null ? loaderVersion : "").toJsonObject());
            }
            if (javaMajor != null) {
                m.put("java_major", JsonValue.JsonNumber.of(javaMajor));
            }
            m.put("default_profile", JsonValue.JsonBoolean.of(defaultProfile));
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceLauncherProfile fromJson(JsonValue val) {
            if (!(val instanceof JsonValue.JsonObject obj)) {
                throw new IllegalArgumentException("Launcher profile must be an object");
            }
            GameEndpoint ep = null;
            if (obj.get("game_endpoint") instanceof JsonValue.JsonObject epObj) {
                ep = GameEndpoint.fromJsonObject(epObj, "launcher.profiles[].game_endpoint");
            }
            ModLoaderType lType = null;
            String lVer = null;
            if (obj.get("loader") instanceof JsonValue.JsonObject lo) {
                String rawT = optStr(lo, "type", null);
                if (rawT != null) {
                    lType = ModLoaderType.parseDeclared(rawT);
                    lVer = optStr(lo, "version", "");
                }
            }
            Integer jm = null;
            if (obj.get("java_major") instanceof JsonValue.JsonNumber jn && jn.isInteger()) {
                jm = jn.asIntExact();
            }
            return new WorkspaceLauncherProfile(
                    reqStr(obj, "id").trim(),
                    optStr(obj, "name", reqStr(obj, "id")).trim(),
                    optStr(obj, "channel", "stable"),
                    reqStr(obj, "release_url").trim(),
                    optStr(obj, "verify_url", null),
                    ep,
                    optStr(obj, "minecraft_version", null),
                    lType,
                    lVer,
                    jm,
                    optBool(obj, "default_profile", false)
            );
        }
    }

    public record WorkspaceLauncherConfig(
            boolean enabled,
            String serverId,
            String displayName,
            String tagline,
            String description,
            String iconUrl,
            String bannerUrl,
            String accentColor,
            GameEndpoint gameEndpoint,
            List<WorkspaceLauncherLink> links,
            List<WorkspaceLauncherBanner> banners,
            List<WorkspaceLauncherProfile> profiles,
            boolean exposeStatusUrl
    ) {
        public static final WorkspaceLauncherConfig DEFAULT = new WorkspaceLauncherConfig(
                false, null, null, "", "", null, null, LauncherManifest.DEFAULT_ACCENT_COLOR,
                null, List.of(), List.of(), List.of(), true
        );

        public WorkspaceLauncherConfig {
            serverId = (serverId == null || serverId.isBlank()) ? null : serverId.trim();
            displayName = (displayName == null || displayName.isBlank()) ? null : displayName.trim();
            tagline = tagline != null ? tagline.trim() : "";
            description = description != null ? description.trim() : "";
            iconUrl = (iconUrl == null || iconUrl.isBlank()) ? null : iconUrl.trim();
            bannerUrl = (bannerUrl == null || bannerUrl.isBlank()) ? null : bannerUrl.trim();
            accentColor = (accentColor == null || accentColor.isBlank()) ? LauncherManifest.DEFAULT_ACCENT_COLOR : accentColor.trim();
            links = List.copyOf(Objects.requireNonNullElse(links, List.of()));
            banners = List.copyOf(Objects.requireNonNullElse(banners, List.of()));
            profiles = List.copyOf(Objects.requireNonNullElse(profiles, List.of()));
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("enabled", JsonValue.JsonBoolean.of(enabled));
            m.put("server_id", strOrNull(serverId));
            m.put("display_name", strOrNull(displayName));
            m.put("tagline", new JsonValue.JsonString(tagline));
            m.put("description", new JsonValue.JsonString(description));
            m.put("icon_url", strOrNull(iconUrl));
            m.put("banner_url", strOrNull(bannerUrl));
            m.put("accent_color", new JsonValue.JsonString(accentColor));
            m.put("game_endpoint", gameEndpoint != null ? gameEndpoint.toJsonObject() : JsonValue.JsonNull.INSTANCE);
            m.put("links", new JsonValue.JsonArray(links.stream().map(l -> (JsonValue) l.toJson()).toList()));
            m.put("banners", new JsonValue.JsonArray(banners.stream().map(b -> (JsonValue) b.toJson()).toList()));
            m.put("profiles", new JsonValue.JsonArray(profiles.stream().map(p -> (JsonValue) p.toJson()).toList()));
            m.put("expose_status_url", JsonValue.JsonBoolean.of(exposeStatusUrl));
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceLauncherConfig fromJson(JsonValue val) {
            if (!(val instanceof JsonValue.JsonObject obj)) {
                return DEFAULT;
            }
            GameEndpoint ep = null;
            if (obj.get("game_endpoint") instanceof JsonValue.JsonObject epObj) {
                ep = GameEndpoint.fromJsonObject(epObj, "launcher.game_endpoint");
            }
            List<WorkspaceLauncherLink> links = new ArrayList<>();
            if (obj.get("links") instanceof JsonValue.JsonArray arr) {
                for (int i = 0; i < arr.size(); i++) {
                    links.add(WorkspaceLauncherLink.fromJson(arr.get(i)));
                }
            }
            List<WorkspaceLauncherBanner> banners = new ArrayList<>();
            if (obj.get("banners") instanceof JsonValue.JsonArray arr) {
                for (int i = 0; i < arr.size(); i++) {
                    banners.add(WorkspaceLauncherBanner.fromJson(arr.get(i)));
                }
            }
            List<WorkspaceLauncherProfile> profiles = new ArrayList<>();
            if (obj.get("profiles") instanceof JsonValue.JsonArray arr) {
                for (int i = 0; i < arr.size(); i++) {
                    profiles.add(WorkspaceLauncherProfile.fromJson(arr.get(i)));
                }
            }
            return new WorkspaceLauncherConfig(
                    optBool(obj, "enabled", false),
                    optStr(obj, "server_id", null),
                    optStr(obj, "display_name", null),
                    optStr(obj, "tagline", ""),
                    optStr(obj, "description", ""),
                    optStr(obj, "icon_url", null),
                    optStr(obj, "banner_url", null),
                    optStr(obj, "accent_color", LauncherManifest.DEFAULT_ACCENT_COLOR),
                    ep,
                    links,
                    banners,
                    profiles,
                    optBool(obj, "expose_status_url", true)
            );
        }
    }

    public record WorkspaceStatusConfig(
            boolean enabled,
            int cacheTtlSeconds,
            List<StatusTargetConfig> targets
    ) {
        public static final WorkspaceStatusConfig DEFAULT = new WorkspaceStatusConfig(
                true, ServerStatusProxyService.DEFAULT_CACHE_TTL_SECONDS, List.of()
        );

        public WorkspaceStatusConfig {
            cacheTtlSeconds = ServerStatusProxyService.clampTtlSeconds(cacheTtlSeconds);
            targets = List.copyOf(Objects.requireNonNullElse(targets, List.of()));
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("enabled", JsonValue.JsonBoolean.of(enabled));
            m.put("cache_ttl_seconds", JsonValue.JsonNumber.of(cacheTtlSeconds));
            m.put("targets", new JsonValue.JsonArray(targets.stream().map(t -> (JsonValue) t.toAdminJson()).toList()));
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceStatusConfig fromJson(JsonValue val) {
            if (!(val instanceof JsonValue.JsonObject obj)) {
                return DEFAULT;
            }
            List<StatusTargetConfig> targets = new ArrayList<>();
            if (obj.get("targets") instanceof JsonValue.JsonArray arr) {
                for (int i = 0; i < arr.size(); i++) {
                    targets.add(StatusTargetConfig.fromJson(arr.get(i), "status.targets[" + i + "]"));
                }
            }
            return new WorkspaceStatusConfig(
                    optBool(obj, "enabled", true),
                    (int) optLong(obj, "cache_ttl_seconds", ServerStatusProxyService.DEFAULT_CACHE_TTL_SECONDS),
                    targets
            );
        }
    }

    public record WorkspaceBundleConfig(
            boolean enabled,
            int targetShardMb
    ) {
        public static final int DEFAULT_TARGET_SHARD_MB = 12;
        public static final int MIN_TARGET_SHARD_MB = 4;
        public static final int MAX_TARGET_SHARD_MB = 32;
        public static final WorkspaceBundleConfig DEFAULT = new WorkspaceBundleConfig(true, DEFAULT_TARGET_SHARD_MB);

        public WorkspaceBundleConfig {
            if (targetShardMb < MIN_TARGET_SHARD_MB || targetShardMb > MAX_TARGET_SHARD_MB) {
                throw new IllegalArgumentException(
                        "bundles.target_shard_mb must be between " + MIN_TARGET_SHARD_MB
                                + " and " + MAX_TARGET_SHARD_MB + ", got " + targetShardMb);
            }
        }

        public BundlePackConfig toBundlePackConfig() {
            if (!enabled) {
                return BundlePackConfig.disabled();
            }
            return BundlePackConfig.validatedUserConfig(
                    true,
                    BundlePackConfig.DEFAULT_MAX_SINGLE_FILE_BYTES,
                    targetShardMb * BundlePackConfig.ONE_MIB
            );
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("enabled", JsonValue.JsonBoolean.of(enabled));
            m.put("target_shard_mb", JsonValue.JsonNumber.of(targetShardMb));
            return new JsonValue.JsonObject(m);
        }

        public static WorkspaceBundleConfig fromJson(JsonValue val) {
            if (!(val instanceof JsonValue.JsonObject obj)) {
                return DEFAULT;
            }
            boolean enabled = optBool(obj, "enabled", true);
            int targetMb = (int) optLong(obj, "target_shard_mb", DEFAULT_TARGET_SHARD_MB);
            return new WorkspaceBundleConfig(enabled, targetMb);
        }
    }

    public record WorkspaceState(
            int schemaVersion,
            String updatedAt,
            WorkspaceSetup setup,
            PackMetadata pack,
            List<WorkspaceMod> mods,
            List<WorkspaceConfigEntry> configs,
            List<WorkspaceOptionalGroup> optionalGroups,
            List<WorkspaceExtraItem> extraItems,
            List<DenseDirectoryEntry> denseDirectories,
            WorkspaceIgnores ignores,
            WorkspaceBranding branding,
            WorkspaceLauncherConfig launcher,
            WorkspaceStatusConfig status,
            WorkspaceBundleConfig bundles
    ) {
        /**
         * Backward-compatible 11-argument constructor defaulting {@code launcher}, {@code status}, and {@code bundles}.
         */
        public WorkspaceState(
                int schemaVersion,
                String updatedAt,
                WorkspaceSetup setup,
                PackMetadata pack,
                List<WorkspaceMod> mods,
                List<WorkspaceConfigEntry> configs,
                List<WorkspaceOptionalGroup> optionalGroups,
                List<WorkspaceExtraItem> extraItems,
                List<DenseDirectoryEntry> denseDirectories,
                WorkspaceIgnores ignores,
                WorkspaceBranding branding
        ) {
            this(
                    schemaVersion, updatedAt, setup, pack, mods, configs, optionalGroups, extraItems,
                    denseDirectories, ignores, branding, WorkspaceLauncherConfig.DEFAULT,
                    WorkspaceStatusConfig.DEFAULT, WorkspaceBundleConfig.DEFAULT
            );
        }

        /**
         * Backward-compatible 13-argument constructor defaulting {@code bundles}.
         */
        public WorkspaceState(
                int schemaVersion,
                String updatedAt,
                WorkspaceSetup setup,
                PackMetadata pack,
                List<WorkspaceMod> mods,
                List<WorkspaceConfigEntry> configs,
                List<WorkspaceOptionalGroup> optionalGroups,
                List<WorkspaceExtraItem> extraItems,
                List<DenseDirectoryEntry> denseDirectories,
                WorkspaceIgnores ignores,
                WorkspaceBranding branding,
                WorkspaceLauncherConfig launcher,
                WorkspaceStatusConfig status
        ) {
            this(
                    schemaVersion, updatedAt, setup, pack, mods, configs, optionalGroups, extraItems,
                    denseDirectories, ignores, branding, launcher, status, WorkspaceBundleConfig.DEFAULT
            );
        }

        public static WorkspaceState empty(String timestamp) {
            return new WorkspaceState(
                    CURRENT_SCHEMA_VERSION,
                    timestamp,
                    WorkspaceSetup.DEFAULT,
                    PackMetadata.DEFAULT,
                    List.of(),
                    List.of(),
                    List.of(),
                    List.of(),
                    List.of(),
                    WorkspaceIgnores.EMPTY,
                    WorkspaceBranding.DEFAULT,
                    WorkspaceLauncherConfig.DEFAULT,
                    WorkspaceStatusConfig.DEFAULT,
                    WorkspaceBundleConfig.DEFAULT
            );
        }

        public WorkspaceState {
            setup = setup != null ? setup : WorkspaceSetup.DEFAULT;
            pack = pack != null ? pack : PackMetadata.DEFAULT;
            mods = List.copyOf(Objects.requireNonNullElse(mods, List.of()));
            configs = List.copyOf(Objects.requireNonNullElse(configs, List.of()));
            optionalGroups = List.copyOf(Objects.requireNonNullElse(optionalGroups, List.of()));
            extraItems = List.copyOf(Objects.requireNonNullElse(extraItems, List.of()));
            denseDirectories = List.copyOf(Objects.requireNonNullElse(denseDirectories, List.of()));
            ignores = ignores != null ? ignores : WorkspaceIgnores.EMPTY;
            branding = branding != null ? branding : WorkspaceBranding.DEFAULT;
            launcher = launcher != null ? launcher : WorkspaceLauncherConfig.DEFAULT;
            status = status != null ? status : WorkspaceStatusConfig.DEFAULT;
            bundles = bundles != null ? bundles : WorkspaceBundleConfig.DEFAULT;
        }

        public WorkspaceState withLauncherAndStatus(
                WorkspaceLauncherConfig nextLauncher,
                WorkspaceStatusConfig nextStatus
        ) {
            return new WorkspaceState(
                    schemaVersion, updatedAt, setup, pack, mods, configs, optionalGroups, extraItems,
                    denseDirectories, ignores, branding,
                    nextLauncher != null ? nextLauncher : launcher,
                    nextStatus != null ? nextStatus : status,
                    bundles
            );
        }

        public WorkspaceState withBundles(WorkspaceBundleConfig nextBundles) {
            return new WorkspaceState(
                    schemaVersion, updatedAt, setup, pack, mods, configs, optionalGroups, extraItems,
                    denseDirectories, ignores, branding, launcher, status,
                    nextBundles != null ? nextBundles : bundles
            );
        }

        public boolean hasAnyOptionalContent() {
            if (!optionalGroups.isEmpty()) {
                return true;
            }
            for (WorkspaceMod m : mods) {
                if (m.isOptional()) {
                    return true;
                }
            }
            for (WorkspaceExtraItem e : extraItems) {
                if (e.isOptional()) {
                    return true;
                }
            }
            return false;
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> root = new LinkedHashMap<>();
            root.put("schema_version", JsonValue.JsonNumber.of(schemaVersion));
            root.put("updated_at", strOrNull(updatedAt));
            root.put("setup", setup.toJson());
            root.put("pack", pack.toJson());
            root.put("mods", new JsonValue.JsonArray(mods.stream().map(m -> (JsonValue) m.toJson()).toList()));
            root.put("configs", new JsonValue.JsonArray(configs.stream().map(c -> (JsonValue) c.toJson()).toList()));
            root.put("optional_groups", new JsonValue.JsonArray(optionalGroups.stream().map(g -> (JsonValue) g.toJson()).toList()));
            root.put("extra_items", new JsonValue.JsonArray(extraItems.stream().map(i -> (JsonValue) i.toJson()).toList()));
            root.put("dense_directories", new JsonValue.JsonArray(denseDirectories.stream().map(d -> (JsonValue) d.toJson()).toList()));
            root.put("ignores", ignores.toJson());
            root.put("branding", branding.toJson());
            root.put("launcher", launcher.toJson());
            root.put("status", status.toJson());
            root.put("bundles", bundles.toJson());
            return new JsonValue.JsonObject(root);
        }

        public static WorkspaceState fromJson(JsonValue.JsonObject root) {
            int schema = (int) optLong(root, "schema_version", CURRENT_SCHEMA_VERSION);
            if (schema != CURRENT_SCHEMA_VERSION) {
                throw new IllegalArgumentException("Unsupported workspace schema_version: " + schema);
            }
            List<WorkspaceMod> mods = new ArrayList<>();
            if (root.get("mods") instanceof JsonValue.JsonArray arr) {
                for (int i = 0; i < arr.size(); i++) {
                    if (arr.get(i) instanceof JsonValue.JsonObject o) {
                        mods.add(WorkspaceMod.fromJson(o));
                    }
                }
            }
            List<WorkspaceConfigEntry> configs = new ArrayList<>();
            if (root.get("configs") instanceof JsonValue.JsonArray arr) {
                for (int i = 0; i < arr.size(); i++) {
                    if (arr.get(i) instanceof JsonValue.JsonObject o) {
                        configs.add(WorkspaceConfigEntry.fromJson(o));
                    }
                }
            }
            List<WorkspaceOptionalGroup> groups = new ArrayList<>();
            if (root.get("optional_groups") instanceof JsonValue.JsonArray arr) {
                for (int i = 0; i < arr.size(); i++) {
                    if (arr.get(i) instanceof JsonValue.JsonObject o) {
                        groups.add(WorkspaceOptionalGroup.fromJson(o));
                    }
                }
            }
            List<WorkspaceExtraItem> extras = new ArrayList<>();
            if (root.get("extra_items") instanceof JsonValue.JsonArray arr) {
                for (int i = 0; i < arr.size(); i++) {
                    if (arr.get(i) instanceof JsonValue.JsonObject o) {
                        extras.add(WorkspaceExtraItem.fromJson(o));
                    }
                }
            }
            List<DenseDirectoryEntry> dense = new ArrayList<>();
            if (root.get("dense_directories") instanceof JsonValue.JsonArray arr) {
                for (int i = 0; i < arr.size(); i++) {
                    if (arr.get(i) instanceof JsonValue.JsonObject o) {
                        dense.add(DenseDirectoryEntry.fromJson(o));
                    }
                }
            }
            return new WorkspaceState(
                    schema,
                    optStr(root, "updated_at", ""),
                    WorkspaceSetup.fromJson(root.get("setup")),
                    PackMetadata.fromJson(root.get("pack")),
                    mods,
                    configs,
                    groups,
                    extras,
                    dense,
                    WorkspaceIgnores.fromJson(root.get("ignores")),
                    WorkspaceBranding.fromJson(root.get("branding")),
                    WorkspaceLauncherConfig.fromJson(root.get("launcher")),
                    WorkspaceStatusConfig.fromJson(root.get("status")),
                    WorkspaceBundleConfig.fromJson(root.get("bundles"))
            );
        }
    }

    // ==================== Helpers ====================

    public static String sideToString(ModSide side) {
        return switch (side) {
            case CLIENT -> "client";
            case SERVER -> "server";
            case BOTH -> "both";
        };
    }

    public static JsonValue strOrNull(String v) {
        return v == null ? JsonValue.JsonNull.INSTANCE : new JsonValue.JsonString(v);
    }

    public static JsonValue.JsonObject stringMapJson(Map<String, String> map) {
        Map<String, JsonValue> out = new LinkedHashMap<>();
        if (map != null) {
            for (Map.Entry<String, String> e : map.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    out.put(e.getKey(), new JsonValue.JsonString(e.getValue()));
                }
            }
        }
        return new JsonValue.JsonObject(out);
    }

    public static JsonValue.JsonArray stringListJson(List<String> list) {
        List<JsonValue> out = new ArrayList<>(list.size());
        for (String s : list) {
            out.add(new JsonValue.JsonString(s));
        }
        return new JsonValue.JsonArray(out);
    }

    public static Map<String, String> readStringMap(JsonValue val) {
        Map<String, String> out = new LinkedHashMap<>();
        if (val instanceof JsonValue.JsonObject obj) {
            for (Map.Entry<String, JsonValue> e : obj.members().entrySet()) {
                if (e.getValue() instanceof JsonValue.JsonString s) {
                    out.put(e.getKey(), s.value());
                }
            }
        }
        return out;
    }

    public static List<String> readStringList(JsonValue val) {
        List<String> out = new ArrayList<>();
        if (val instanceof JsonValue.JsonArray arr) {
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                    out.add(s.value().trim());
                }
            }
        }
        return out;
    }

    static String reqStr(JsonValue.JsonObject obj, String key) {
        JsonValue v = obj.get(key);
        if (v instanceof JsonValue.JsonString s && !s.value().isBlank()) {
            return s.value();
        }
        throw new IllegalArgumentException("Missing required string '" + key + "'");
    }

    static String optStr(JsonValue.JsonObject obj, String key, String def) {
        JsonValue v = obj.get(key);
        return (v instanceof JsonValue.JsonString s && !s.value().isBlank()) ? s.value() : def;
    }

    static long optLong(JsonValue.JsonObject obj, String key, long def) {
        JsonValue v = obj.get(key);
        if (v instanceof JsonValue.JsonNumber n && n.isInteger()) {
            try {
                return n.asLongExact();
            } catch (NumberFormatException ignored) {
            }
        }
        return def;
    }

    static boolean optBool(JsonValue.JsonObject obj, String key, boolean def) {
        JsonValue v = obj.get(key);
        return (v instanceof JsonValue.JsonBoolean b) ? b.value() : def;
    }
}
