package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Manifest stored inside {@code .chiffon-staging/<version>/extract-manifests/} describing the exact
 * files produced by a directory-level {@link JournalOperation.Type#REPLACE_DIR} archive extraction
 * together with previously managed hashes for safe FR-9.5 user-file preservation during commit.
 */
public record ExtractDirManifest(
        String extractDir,
        boolean stateWasValid,
        List<FileEntry> entries,
        Map<String, PreviousHash> previousManaged
) {
    public record FileEntry(String targetRelativePath, String sha256, long sizeBytes) {
        public FileEntry {
            Objects.requireNonNull(targetRelativePath, "targetRelativePath");
            sha256 = HashUtil.normalizeHex(HashAlgorithm.SHA256, sha256);
            if (sizeBytes < 0) {
                throw new IllegalArgumentException("sizeBytes must not be negative");
            }
        }
    }

    public record PreviousHash(HashAlgorithm hashFormat, String hash) {
        public PreviousHash {
            Objects.requireNonNull(hashFormat, "hashFormat");
            hash = HashUtil.normalizeHex(hashFormat, hash);
        }
    }

    public ExtractDirManifest {
        Objects.requireNonNull(extractDir, "extractDir");
        entries = List.copyOf(Objects.requireNonNull(entries, "entries"));
        previousManaged = Collections.unmodifiableMap(new LinkedHashMap<>(
                Objects.requireNonNullElse(previousManaged, Map.of())
        ));
    }

    public byte[] toJsonBytes() {
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("extract_dir", new JsonValue.JsonString(extractDir));
        root.put("state_was_valid", JsonValue.JsonBoolean.of(stateWasValid));

        List<JsonValue> arr = new ArrayList<>(entries.size());
        for (FileEntry e : entries) {
            Map<String, JsonValue> obj = new LinkedHashMap<>();
            obj.put("path", new JsonValue.JsonString(e.targetRelativePath()));
            obj.put("sha256", new JsonValue.JsonString(e.sha256()));
            obj.put("size", new JsonValue.JsonNumber(Long.toString(e.sizeBytes())));
            arr.add(new JsonValue.JsonObject(obj));
        }
        root.put("entries", new JsonValue.JsonArray(arr));

        Map<String, JsonValue> prevObj = new LinkedHashMap<>();
        for (Map.Entry<String, PreviousHash> e : previousManaged.entrySet()) {
            Map<String, JsonValue> rec = new LinkedHashMap<>();
            rec.put("hash_format", new JsonValue.JsonString(e.getValue().hashFormat().packwizName()));
            rec.put("hash", new JsonValue.JsonString(e.getValue().hash()));
            prevObj.put(e.getKey(), new JsonValue.JsonObject(rec));
        }
        root.put("previous_managed", new JsonValue.JsonObject(prevObj));

        return JsonWriter.writePrettyBytes(new JsonValue.JsonObject(root));
    }

    public static ExtractDirManifest loadAndVerify(Path manifestPath, String expectedSha256) throws IOException {
        byte[] raw = Files.readAllBytes(manifestPath);
        String actualSha = HashUtil.sha256Hex(raw);
        if (!HashUtil.constantTimeEqualsHex(expectedSha256, actualSha)) {
            throw new IOException("Extract directory manifest checksum mismatch at " + manifestPath
                    + ": expected=" + expectedSha256 + ", actual=" + actualSha);
        }
        try {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(raw);
            String extractDir = requireString(root, "extract_dir");
            boolean stateWasValid = root.get("state_was_valid") instanceof JsonValue.JsonBoolean b && b.value();

            JsonValue entriesVal = root.get("entries");
            if (!(entriesVal instanceof JsonValue.JsonArray arr)) {
                throw new IllegalArgumentException("'entries' must be an array");
            }
            List<FileEntry> entries = new ArrayList<>(arr.size());
            for (int i = 0; i < arr.size(); i++) {
                if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                    throw new IllegalArgumentException("entries[" + i + "] must be an object");
                }
                entries.add(new FileEntry(
                        requireString(obj, "path"),
                        requireString(obj, "sha256"),
                        requireLong(obj, "size")
                ));
            }

            Map<String, PreviousHash> prevMap = new LinkedHashMap<>();
            JsonValue prevVal = root.get("previous_managed");
            if (prevVal instanceof JsonValue.JsonObject prevObj) {
                for (Map.Entry<String, JsonValue> e : prevObj.members().entrySet()) {
                    if (!(e.getValue() instanceof JsonValue.JsonObject rec)) {
                        throw new IllegalArgumentException("previous_managed['" + e.getKey() + "'] must be an object");
                    }
                    prevMap.put(e.getKey(), new PreviousHash(
                            HashAlgorithm.fromPackwizName(requireString(rec, "hash_format")),
                            requireString(rec, "hash")
                    ));
                }
            }
            return new ExtractDirManifest(extractDir, stateWasValid, entries, prevMap);
        } catch (JsonParseException | IllegalArgumentException e) {
            throw new IOException("Corrupt extract directory manifest at " + manifestPath + ": " + e.getMessage(), e);
        }
    }

    private static String requireString(JsonValue.JsonObject obj, String key) {
        JsonValue v = obj.get(key);
        if (v instanceof JsonValue.JsonString s && !s.value().isBlank()) {
            return s.value();
        }
        throw new IllegalArgumentException("Missing or invalid string field '" + key + "'");
    }

    private static long requireLong(JsonValue.JsonObject obj, String key) {
        JsonValue v = obj.get(key);
        if (v instanceof JsonValue.JsonNumber n) {
            return n.asLongExact();
        }
        throw new IllegalArgumentException("Missing or invalid long field '" + key + "'");
    }
}
