package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.bundle.BundleSpec;
import dev.chiffonupdater.core.json.JsonValue;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalLong;

/**
 * Canonical {@code release.json} (Schema v1) serializer shared between {@code :cli} ({@code ReleaseBuilder})
 * and {@code :server} ({@code WorkspacePublisher}).
 */
public final class ReleaseManifestWriter {
    private ReleaseManifestWriter() {
    }

    public static JsonValue.JsonObject buildReleaseJsonObject(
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
            String packId
    ) {
        return buildReleaseJsonObject(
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
                packId,
                null,
                null
        );
    }

    public static JsonValue.JsonObject buildReleaseJsonObject(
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
            String packId,
            JsonValue.JsonArray optionalCategoriesJson,
            JsonValue.JsonArray optionalItemsJson
    ) {
        return buildReleaseJsonObject(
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
                packId,
                optionalCategoriesJson,
                optionalItemsJson,
                null,
                null
        );
    }

    public static JsonValue.JsonObject buildReleaseJsonObject(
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
            String packId,
            JsonValue.JsonArray optionalCategoriesJson,
            JsonValue.JsonArray optionalItemsJson,
            JsonValue.JsonArray bundlesJson,
            JsonValue.JsonArray serverBundlesJson
    ) {
        Objects.requireNonNull(version, "version");
        Objects.requireNonNull(channel, "channel");
        Objects.requireNonNull(publishedRaw, "publishedRaw");
        Objects.requireNonNull(keyId, "keyId");
        Objects.requireNonNull(packUrl, "packUrl");
        Objects.requireNonNull(packSha256, "packSha256");

        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", new JsonValue.JsonNumber(Integer.toString(ReleaseManifest.CURRENT_SCHEMA_VERSION)));
        root.put("version", new JsonValue.JsonString(version));
        root.put("channel", new JsonValue.JsonString(channel));
        root.put("published", new JsonValue.JsonString(publishedRaw));
        root.put("key_id", new JsonValue.JsonString(keyId));
        if (packId != null && !packId.isBlank()) {
            root.put("pack_id", new JsonValue.JsonString(packId.trim()));
        }

        Map<String, JsonValue> packObj = new LinkedHashMap<>();
        packObj.put("url", new JsonValue.JsonString(packUrl));
        packObj.put("sha256", new JsonValue.JsonString(packSha256));
        root.put("pack", new JsonValue.JsonObject(packObj));

        if (serverIndexUrl != null && !serverIndexUrl.isBlank() && serverIndexSha256 != null && !serverIndexSha256.isBlank()) {
            Map<String, JsonValue> serverIdxObj = new LinkedHashMap<>();
            serverIdxObj.put("url", new JsonValue.JsonString(serverIndexUrl));
            serverIdxObj.put("sha256", new JsonValue.JsonString(serverIndexSha256));
            serverIdxObj.put("file_count", new JsonValue.JsonNumber(Integer.toString(serverFileCount)));
            root.put("server_index", new JsonValue.JsonObject(serverIdxObj));
        }

        if ((titles != null && !titles.isEmpty()) || (bodies != null && !bodies.isEmpty())) {
            Map<String, JsonValue> ann = new LinkedHashMap<>();
            ann.put("title", toStringObject(titles));
            ann.put("body", toStringObject(bodies));
            root.put("announcement", new JsonValue.JsonObject(ann));
        }

        if (ffmpegJson != null) {
            root.put("ffmpeg", ffmpegJson);
        } else {
            root.put("ffmpeg", new JsonValue.JsonObject(Map.of()));
        }

        if (maxFileBytes != null && maxFileBytes.isPresent()) {
            root.put("max_file_bytes", new JsonValue.JsonNumber(Long.toString(maxFileBytes.getAsLong())));
        }

        if (optionalGroupsJson != null && !optionalGroupsJson.isEmpty()) {
            root.put("optional_groups", optionalGroupsJson);
        }

        if (optionalCategoriesJson != null && !optionalCategoriesJson.isEmpty()) {
            root.put("optional_categories", optionalCategoriesJson);
        }

        if (optionalItemsJson != null && !optionalItemsJson.isEmpty()) {
            root.put("optional_items", optionalItemsJson);
        }

        if (agreementManifestJson != null) {
            root.put("agreement", agreementManifestJson);
        }

        if (environmentJson != null && !environmentJson.members().isEmpty()) {
            root.put("environment", environmentJson);
        }

        if (mcefRuntimeJson != null && !mcefRuntimeJson.members().isEmpty()) {
            root.put("mcef_runtime", mcefRuntimeJson);
        }

        if (bundlesJson != null && !bundlesJson.isEmpty()) {
            root.put("bundles", bundlesJson);
        }

        if (serverBundlesJson != null && !serverBundlesJson.isEmpty()) {
            root.put("server_bundles", serverBundlesJson);
        }

        return new JsonValue.JsonObject(root);
    }

    /**
     * Serializes {@link BundleSpec} entries for {@code release.json} {@code bundles[]} / {@code server_bundles[]}.
     */
    public static JsonValue.JsonArray bundlesToJson(List<BundleSpec> bundles) {
        if (bundles == null || bundles.isEmpty()) {
            return new JsonValue.JsonArray(List.of());
        }
        List<JsonValue> arr = new ArrayList<>(bundles.size());
        for (BundleSpec b : bundles) {
            arr.add(b.toJsonObject());
        }
        return new JsonValue.JsonArray(arr);
    }

    public static JsonValue.JsonObject toStringObject(Map<String, String> map) {
        Map<String, JsonValue> members = new LinkedHashMap<>();
        if (map != null) {
            for (Map.Entry<String, String> e : map.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    members.put(e.getKey(), new JsonValue.JsonString(e.getValue()));
                }
            }
        }
        return new JsonValue.JsonObject(members);
    }

    /**
     * Serializes {@link OptionalCategorySpec} entries for {@code release.json} {@code optional_categories[]}.
     */
    public static JsonValue.JsonArray optionalCategoriesToJson(List<OptionalCategorySpec> categories) {
        if (categories == null || categories.isEmpty()) {
            return new JsonValue.JsonArray(List.of());
        }
        List<JsonValue> arr = new ArrayList<>(categories.size());
        for (OptionalCategorySpec cat : categories) {
            Map<String, JsonValue> obj = new LinkedHashMap<>();
            obj.put("id", new JsonValue.JsonString(cat.id().jsonValue()));
            obj.put("name", toStringObject(cat.name()));
            if (!cat.description().isEmpty()) {
                obj.put("description", toStringObject(cat.description()));
            }
            obj.put("item_count", new JsonValue.JsonNumber(Integer.toString(cat.itemCount())));
            obj.put("total_bytes", new JsonValue.JsonNumber(Long.toString(cat.totalBytes())));
            arr.add(new JsonValue.JsonObject(obj));
        }
        return new JsonValue.JsonArray(arr);
    }

    /**
     * Serializes {@link OptionalItemSpec} entries for {@code release.json} {@code optional_items[]}.
     * Explicitly NEVER emits {@code installedState}.
     */
    public static JsonValue.JsonArray optionalItemsToJson(List<OptionalItemSpec> items) {
        if (items == null || items.isEmpty()) {
            return new JsonValue.JsonArray(List.of());
        }
        List<JsonValue> arr = new ArrayList<>(items.size());
        for (OptionalItemSpec item : items) {
            Map<String, JsonValue> obj = new LinkedHashMap<>();
            obj.put("id", new JsonValue.JsonString(item.id()));
            obj.put("category", new JsonValue.JsonString(item.category().jsonValue()));
            obj.put("name", new JsonValue.JsonString(item.name()));
            obj.put("filename", new JsonValue.JsonString(item.filename()));
            obj.put("target_rel_path", new JsonValue.JsonString(item.targetRelPath()));
            obj.put("size_bytes", new JsonValue.JsonNumber(Long.toString(item.sizeBytes())));
            if (item.sha256() != null) {
                obj.put("sha256", new JsonValue.JsonString(item.sha256()));
            }
            if (item.sha512() != null) {
                obj.put("sha512", new JsonValue.JsonString(item.sha512()));
            }
            obj.put("default_enabled", JsonValue.JsonBoolean.of(item.defaultEnabled()));
            obj.put("apply_mode", new JsonValue.JsonString(item.applyMode().jsonValue()));
            obj.put("archive_format", new JsonValue.JsonString(item.archiveFormat().jsonValue()));
            if (item.legacyGroupId() != null) {
                obj.put("legacy_group_id", new JsonValue.JsonString(item.legacyGroupId()));
            }
            if (item.downloadUrl() != null) {
                obj.put("download_url", new JsonValue.JsonString(item.downloadUrl().toString()));
            }
            if (item.worldFolderName() != null) {
                obj.put("world_folder_name", new JsonValue.JsonString(item.worldFolderName()));
            }
            if (!item.requires().isEmpty()) {
                obj.put("requires", toStringArray(item.requires()));
            }
            if (!item.conflicts().isEmpty()) {
                obj.put("conflicts", toStringArray(item.conflicts()));
            }
            arr.add(new JsonValue.JsonObject(obj));
        }
        return new JsonValue.JsonArray(arr);
    }

    private static JsonValue.JsonArray toStringArray(List<String> values) {
        List<JsonValue> arr = new ArrayList<>(values.size());
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                arr.add(new JsonValue.JsonString(v.trim()));
            }
        }
        return new JsonValue.JsonArray(arr);
    }
}
