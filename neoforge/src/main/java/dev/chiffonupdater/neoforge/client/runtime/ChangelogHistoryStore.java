package dev.chiffonupdater.neoforge.client.runtime;

import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.AnnouncementContent;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.VerifiedRelease;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Local cache of verified release announcements ({@code <instance>/.chiffon-changelog.json})
 * backing the main menu "Changelog" modal when up to date (FR-4.3).
 */
public final class ChangelogHistoryStore {
    private static final String FILENAME = ".chiffon-changelog.json";
    private static final int SCHEMA_VERSION = 1;
    private static final int MAX_ENTRIES = 12;

    public record Entry(
            String version,
            String channel,
            String published,
            String keyId,
            String keyFingerprint16,
            Map<String, String> titles,
            Map<String, String> bodies
    ) {
        public Entry {
            titles = titles == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(titles));
            bodies = bodies == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(bodies));
        }

        public String titleFor(String locale) {
            if (locale != null && titles.containsKey(locale)) {
                return titles.get(locale);
            }
            if (titles.containsKey("en_us")) {
                return titles.get("en_us");
            }
            return titles.isEmpty() ? version : titles.values().iterator().next();
        }

        public String bodyFor(String locale) {
            if (locale != null && bodies.containsKey(locale)) {
                return bodies.get(locale);
            }
            if (bodies.containsKey("en_us")) {
                return bodies.get("en_us");
            }
            return bodies.isEmpty() ? "" : bodies.values().iterator().next();
        }
    }

    private ChangelogHistoryStore() {
    }

    public static List<Entry> load(Path instanceRoot) {
        Path file = instanceRoot.toAbsolutePath().normalize().resolve(FILENAME);
        if (!Files.isRegularFile(file)) {
            return List.of();
        }
        try {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(Files.readAllBytes(file));
            JsonValue entriesVal = root.get("entries");
            if (!(entriesVal instanceof JsonValue.JsonArray arr)) {
                return List.of();
            }
            List<Entry> result = new ArrayList<>(arr.size());
            for (int i = 0; i < arr.size(); i++) {
                if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                    continue;
                }
                String version = str(obj, "version");
                if (version == null || version.isBlank()) {
                    continue;
                }
                result.add(new Entry(
                        version,
                        strOr(obj, "channel", "stable"),
                        strOr(obj, "published", ""),
                        strOr(obj, "key_id", ""),
                        strOr(obj, "key_fingerprint", ""),
                        readStringMap(obj.get("title")),
                        readStringMap(obj.get("body"))
                ));
            }
            return List.copyOf(result);
        } catch (IOException | JsonParseException | IllegalArgumentException e) {
            return List.of();
        }
    }

    public static void recordVerifiedRelease(Path instanceRoot, VerifiedRelease verified) {
        if (verified == null) {
            return;
        }
        ReleaseManifest manifest = verified.manifest();
        Map<String, String> titles = manifest.announcement().map(AnnouncementContent::title).orElse(Map.of());
        Map<String, String> bodies = manifest.announcement().map(AnnouncementContent::body).orElse(Map.of());
        String fp = verified.signingKey().shortFingerprint();
        Entry fresh = new Entry(
                manifest.version(),
                manifest.channel(),
                manifest.publishedRaw(),
                manifest.keyId(),
                fp,
                titles,
                bodies
        );

        List<Entry> existing = new ArrayList<>(load(instanceRoot));
        existing.removeIf(e -> e.version().equals(fresh.version()));
        existing.add(0, fresh);
        if (existing.size() > MAX_ENTRIES) {
            existing = new ArrayList<>(existing.subList(0, MAX_ENTRIES));
        }
        saveQuietly(instanceRoot, existing);
    }

    private static void saveQuietly(Path instanceRoot, List<Entry> entries) {
        Path file = instanceRoot.toAbsolutePath().normalize().resolve(FILENAME);
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", new JsonValue.JsonNumber(Integer.toString(SCHEMA_VERSION)));
        List<JsonValue> arr = new ArrayList<>(entries.size());
        for (Entry e : entries) {
            Map<String, JsonValue> item = new LinkedHashMap<>();
            item.put("version", new JsonValue.JsonString(e.version()));
            item.put("channel", new JsonValue.JsonString(e.channel()));
            item.put("published", new JsonValue.JsonString(e.published()));
            item.put("key_id", new JsonValue.JsonString(e.keyId()));
            item.put("key_fingerprint", new JsonValue.JsonString(e.keyFingerprint16()));
            item.put("title", writeStringMap(e.titles()));
            item.put("body", writeStringMap(e.bodies()));
            arr.add(new JsonValue.JsonObject(item));
        }
        root.put("entries", new JsonValue.JsonArray(arr));
        try {
            AtomicFileOps.writeAtomically(file, JsonWriter.writePrettyBytes(new JsonValue.JsonObject(root)));
        } catch (IOException ignored) {
        }
    }

    private static String str(JsonValue.JsonObject obj, String key) {
        return obj.get(key) instanceof JsonValue.JsonString s ? s.value() : null;
    }

    private static String strOr(JsonValue.JsonObject obj, String key, String fallback) {
        String v = str(obj, key);
        return v != null ? v : fallback;
    }

    private static Map<String, String> readStringMap(JsonValue val) {
        if (!(val instanceof JsonValue.JsonObject obj)) {
            return Map.of();
        }
        Map<String, String> map = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> e : obj.members().entrySet()) {
            if (e.getValue() instanceof JsonValue.JsonString s) {
                map.put(e.getKey(), s.value());
            }
        }
        return map;
    }

    private static JsonValue.JsonObject writeStringMap(Map<String, String> map) {
        Map<String, JsonValue> members = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : map.entrySet()) {
            members.put(e.getKey(), new JsonValue.JsonString(e.getValue()));
        }
        return new JsonValue.JsonObject(members);
    }
}
