package dev.chiffonupdater.core.handshake;

import dev.chiffonupdater.core.json.JsonValue;

import java.time.OffsetDateTime;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Signed temporary operational notice embedded in handshake payloads (FR-3.14, FR-3.19, A32).
 * Must be rendered strictly via the pure-text Markdown subset (§4.2).
 */
public record LiveNotice(
        String id,
        String publishedRaw,
        OffsetDateTime published,
        Map<String, String> title,
        Map<String, String> body
) {
    public LiveNotice {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(publishedRaw, "publishedRaw");
        Objects.requireNonNull(published, "published");
        title = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(title, "title")));
        body = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(body, "body")));
        if (id.isBlank()) {
            throw new IllegalArgumentException("live_notice.id must not be blank");
        }
    }

    public Optional<String> titleFor(String locale) {
        return pickLocalized(title, locale);
    }

    public Optional<String> bodyFor(String locale) {
        return pickLocalized(body, locale);
    }

    public JsonValue.JsonObject toJson() {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("id", new JsonValue.JsonString(id));
        obj.put("published", new JsonValue.JsonString(publishedRaw));
        obj.put("title", toLocalizedJson(title));
        obj.put("body", toLocalizedJson(body));
        return new JsonValue.JsonObject(obj);
    }

    private static JsonValue.JsonObject toLocalizedJson(Map<String, String> map) {
        Map<String, JsonValue> res = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : map.entrySet()) {
            res.put(e.getKey(), new JsonValue.JsonString(e.getValue()));
        }
        return new JsonValue.JsonObject(res);
    }

    private static Optional<String> pickLocalized(Map<String, String> map, String locale) {
        if (map.isEmpty()) {
            return Optional.empty();
        }
        if (locale != null && map.containsKey(locale)) {
            return Optional.of(map.get(locale));
        }
        if (map.containsKey("en_us")) {
            return Optional.of(map.get("en_us"));
        }
        if (map.containsKey("zh_cn")) {
            return Optional.of(map.get("zh_cn"));
        }
        return Optional.of(map.values().iterator().next());
    }
}
