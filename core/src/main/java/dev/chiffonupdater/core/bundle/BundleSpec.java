package dev.chiffonupdater.core.bundle;

import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonValue;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Signed manifest declaration for a content-addressed sharded small-file ZIP bundle
 * ({@code bundles/bundle-<sha256前16>.zip}) in {@code release.json}'s optional {@code bundles[]}
 * or {@code server_bundles[]} arrays.
 *
 * <p>Every entry inside a bundle still retains its normal entry in {@code index-client-*.toml} /
 * {@code index-server-*.toml} so legacy {@code 0.1.x}/{@code 0.2.x} clients ignore bundles
 * transparently and newer clients can fall back to individual file downloads whenever needed.
 */
public record BundleSpec(
        String id,
        String path,
        URI url,
        String sha256,
        long sizeBytes,
        long uncompressedBytes,
        String optionalGroup,
        String optionalItemId,
        List<Entry> entries
) {
    public record Entry(
            String path,
            String sha256,
            long sizeBytes
    ) {
        public Entry {
            Objects.requireNonNull(path, "path");
            if (path.isBlank()) {
                throw new IllegalArgumentException("Bundle entry path must not be blank");
            }
            sha256 = HashUtil.normalizeSha256Hex(sha256);
            if (sizeBytes < 0L) {
                throw new IllegalArgumentException("Bundle entry sizeBytes must not be negative: " + sizeBytes);
            }
        }

        public JsonValue.JsonObject toJsonObject() {
            Map<String, JsonValue> obj = new LinkedHashMap<>();
            obj.put("path", new JsonValue.JsonString(path));
            obj.put("sha256", new JsonValue.JsonString(sha256));
            obj.put("size_bytes", JsonValue.JsonNumber.of(sizeBytes));
            return new JsonValue.JsonObject(obj);
        }
    }

    public BundleSpec {
        Objects.requireNonNull(id, "id");
        if (id.isBlank()) {
            throw new IllegalArgumentException("Bundle id must not be blank");
        }
        id = id.trim();
        Objects.requireNonNull(path, "path");
        if (path.isBlank()) {
            throw new IllegalArgumentException("Bundle path must not be blank");
        }
        path = path.trim();
        Objects.requireNonNull(url, "url");
        sha256 = HashUtil.normalizeSha256Hex(sha256);
        if (sizeBytes < 0L) {
            throw new IllegalArgumentException("Bundle sizeBytes must not be negative: " + sizeBytes);
        }
        if (uncompressedBytes < 0L) {
            uncompressedBytes = sizeBytes;
        }
        optionalGroup = (optionalGroup == null || optionalGroup.isBlank()) ? null : optionalGroup.trim();
        optionalItemId = (optionalItemId == null || optionalItemId.isBlank()) ? null : optionalItemId.trim();
        entries = List.copyOf(Objects.requireNonNull(entries, "entries"));
        if (entries.isEmpty()) {
            throw new IllegalArgumentException("BundleSpec must contain at least one entry");
        }
    }

    public boolean isOptionalScoped() {
        return optionalGroup != null || optionalItemId != null;
    }

    public Entry findEntry(String targetRelativePath) {
        if (targetRelativePath == null) {
            return null;
        }
        for (Entry e : entries) {
            if (e.path().equals(targetRelativePath)) {
                return e;
            }
        }
        return null;
    }

    public Map<String, Entry> entriesByLowerPath() {
        Map<String, Entry> map = new LinkedHashMap<>(entries.size());
        for (Entry e : entries) {
            map.put(e.path().toLowerCase(Locale.ROOT), e);
        }
        return map;
    }

    public JsonValue.JsonObject toJsonObject() {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("id", new JsonValue.JsonString(id));
        obj.put("path", new JsonValue.JsonString(path));
        obj.put("url", new JsonValue.JsonString(url.toASCIIString()));
        obj.put("sha256", new JsonValue.JsonString(sha256));
        obj.put("size_bytes", JsonValue.JsonNumber.of(sizeBytes));
        obj.put("uncompressed_bytes", JsonValue.JsonNumber.of(uncompressedBytes));
        if (optionalGroup != null) {
            obj.put("optional_group", new JsonValue.JsonString(optionalGroup));
        }
        if (optionalItemId != null) {
            obj.put("optional_item_id", new JsonValue.JsonString(optionalItemId));
        }
        List<JsonValue> arr = new ArrayList<>(entries.size());
        for (Entry e : entries) {
            arr.add(e.toJsonObject());
        }
        obj.put("entries", new JsonValue.JsonArray(arr));
        return new JsonValue.JsonObject(obj);
    }
}
