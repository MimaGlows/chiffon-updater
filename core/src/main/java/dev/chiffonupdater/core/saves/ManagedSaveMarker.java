package dev.chiffonupdater.core.saves;

import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Lightweight managed marker persisted inside an installed optional singleplayer world directory
 * ({@code saves/<world>/.chiffon-managed-save.json}).
 *
 * <p>Client-side installation checks rely strictly on directory existence + {@code level.dat} + this marker's
 * {@code item_id} so player gameplay edits (chunks, playerdata, level.dat updates) NEVER trigger re-download.
 */
public record ManagedSaveMarker(
        int schemaVersion,
        String itemId,
        String worldName,
        String installedFolder,
        String archiveSha256,
        String installedAt
) {
    public static final int CURRENT_SCHEMA_VERSION = 1;
    public static final String MARKER_FILE_NAME = ".chiffon-managed-save.json";

    public ManagedSaveMarker {
        if (schemaVersion <= 0) {
            throw new IllegalArgumentException("schemaVersion must be positive");
        }
        Objects.requireNonNull(itemId, "itemId");
        itemId = itemId.trim();
        if (itemId.isEmpty()) {
            throw new IllegalArgumentException("itemId must not be blank");
        }
        worldName = worldName == null ? "" : worldName.trim();
        installedFolder = installedFolder == null ? "" : installedFolder.trim();
        archiveSha256 = HashUtil.normalizeSha256Hex(archiveSha256);
        installedAt = (installedAt == null || installedAt.isBlank()) ? Instant.now().toString() : installedAt.trim();
    }

    public static ManagedSaveMarker create(
            String itemId,
            String worldName,
            String installedFolder,
            String archiveSha256
    ) {
        return new ManagedSaveMarker(
                CURRENT_SCHEMA_VERSION,
                itemId,
                worldName,
                installedFolder,
                archiveSha256,
                Instant.now().toString()
        );
    }

    public JsonValue.JsonObject toJson() {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("schema_version", new JsonValue.JsonNumber(Integer.toString(schemaVersion)));
        obj.put("item_id", new JsonValue.JsonString(itemId));
        obj.put("world_name", new JsonValue.JsonString(worldName));
        obj.put("installed_folder", new JsonValue.JsonString(installedFolder));
        obj.put("archive_sha256", new JsonValue.JsonString(archiveSha256));
        obj.put("installed_at", new JsonValue.JsonString(installedAt));
        return new JsonValue.JsonObject(obj);
    }

    public static void write(Path worldDir, ManagedSaveMarker marker) throws IOException {
        Objects.requireNonNull(worldDir, "worldDir");
        Objects.requireNonNull(marker, "marker");
        Path markerFile = worldDir.resolve(MARKER_FILE_NAME);
        AtomicFileOps.writeAtomically(markerFile, JsonWriter.writePrettyBytes(marker.toJson()));
    }

    public static Optional<ManagedSaveMarker> read(Path worldDir) {
        if (worldDir == null || !Files.isDirectory(worldDir)) {
            return Optional.empty();
        }
        Path markerFile = worldDir.resolve(MARKER_FILE_NAME);
        if (!Files.isRegularFile(markerFile) || Files.isSymbolicLink(markerFile)) {
            return Optional.empty();
        }
        try {
            byte[] bytes = Files.readAllBytes(markerFile);
            if (bytes.length == 0 || bytes.length > 64 * 1024) {
                return Optional.empty();
            }
            JsonValue.JsonObject obj = StrictJsonParser.parseObject(bytes);
            int schema = obj.get("schema_version") instanceof JsonValue.JsonNumber n && n.isInteger()
                    ? n.asIntExact()
                    : 0;
            if (schema != CURRENT_SCHEMA_VERSION) {
                return Optional.empty();
            }
            String itemId = obj.get("item_id") instanceof JsonValue.JsonString s ? s.value().trim() : "";
            String worldName = obj.get("world_name") instanceof JsonValue.JsonString s ? s.value().trim() : "";
            String installedFolder = obj.get("installed_folder") instanceof JsonValue.JsonString s ? s.value().trim() : "";
            String sha = obj.get("archive_sha256") instanceof JsonValue.JsonString s ? s.value().trim() : "";
            String installedAt = obj.get("installed_at") instanceof JsonValue.JsonString s ? s.value().trim() : "";
            if (itemId.isEmpty() || !HashUtil.isValidSha256Hex(sha)) {
                return Optional.empty();
            }
            return Optional.of(new ManagedSaveMarker(schema, itemId, worldName, installedFolder, sha, installedAt));
        } catch (IOException | JsonParseException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
