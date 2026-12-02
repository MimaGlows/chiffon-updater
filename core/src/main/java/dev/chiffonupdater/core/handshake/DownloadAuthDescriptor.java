package dev.chiffonupdater.core.handshake;

import dev.chiffonupdater.core.json.JsonValue;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Signed download authorization requirement descriptor embedded in handshake payload.
 * Declares ONLY whether a user passcode is required and optional localized plain-text hints.
 */
public record DownloadAuthDescriptor(
        boolean required,
        Map<String, String> hint
) {
    public static final DownloadAuthDescriptor NOT_REQUIRED = new DownloadAuthDescriptor(false, Map.of());

    public DownloadAuthDescriptor {
        hint = hint == null || hint.isEmpty()
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(hint));
    }

    public JsonValue.JsonObject toJson() {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("required", new JsonValue.JsonBoolean(required));
        Map<String, JsonValue> hintObj = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : hint.entrySet()) {
            hintObj.put(e.getKey(), new JsonValue.JsonString(e.getValue()));
        }
        obj.put("hint", new JsonValue.JsonObject(hintObj));
        return new JsonValue.JsonObject(obj);
    }
}
