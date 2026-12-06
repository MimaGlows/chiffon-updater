package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.json.JsonValue;

import java.util.LinkedHashMap;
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

        if (agreementManifestJson != null) {
            root.put("agreement", agreementManifestJson);
        }

        if (environmentJson != null && !environmentJson.members().isEmpty()) {
            root.put("environment", environmentJson);
        }

        if (mcefRuntimeJson != null && !mcefRuntimeJson.members().isEmpty()) {
            root.put("mcef_runtime", mcefRuntimeJson);
        }

        return new JsonValue.JsonObject(root);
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
}
