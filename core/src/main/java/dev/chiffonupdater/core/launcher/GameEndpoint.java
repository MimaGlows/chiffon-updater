package dev.chiffonupdater.core.launcher;

import dev.chiffonupdater.core.json.JsonValue;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Validated public Minecraft server join endpoint ({@code { "host": "...", "port": 25565 }})
 * used in {@code chiffon.json}'s optional {@code launcher.game_endpoint} and {@code chiffon-launcher.json}
 * profiles. Strictly represents player-facing join endpoints — never internal backend topology.
 */
public record GameEndpoint(
        String host,
        int port
) {
    public static final int DEFAULT_MINECRAFT_PORT = 25565;
    private static final int MAX_HOST_LENGTH = 253;

    public GameEndpoint {
        Objects.requireNonNull(host, "host");
        String trimmed = host.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_HOST_LENGTH) {
            throw new IllegalArgumentException("GameEndpoint host must be 1.." + MAX_HOST_LENGTH + " chars");
        }
        if (trimmed.contains("://") || trimmed.indexOf('/') >= 0 || trimmed.indexOf('?') >= 0
                || trimmed.indexOf('#') >= 0 || trimmed.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("GameEndpoint host must be a bare hostname or IP literal: " + trimmed);
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c <= 0x20 || c == 0x7F) {
                throw new IllegalArgumentException("GameEndpoint host must not contain whitespace or control characters");
            }
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("GameEndpoint port must be in [1, 65535], got " + port);
        }
        host = trimmed;
    }

    public static GameEndpoint of(String host) {
        return new GameEndpoint(host, DEFAULT_MINECRAFT_PORT);
    }

    public String displayAddress() {
        return port == DEFAULT_MINECRAFT_PORT ? host : (host + ":" + port);
    }

    public JsonValue.JsonObject toJsonObject() {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("host", new JsonValue.JsonString(host));
        obj.put("port", JsonValue.JsonNumber.of(port));
        return new JsonValue.JsonObject(obj);
    }

    public static GameEndpoint fromJsonObject(JsonValue.JsonObject obj, String fieldPath) {
        Objects.requireNonNull(obj, "obj");
        JsonValue hostVal = obj.get("host");
        if (!(hostVal instanceof JsonValue.JsonString hs) || hs.value().isBlank()) {
            throw new IllegalArgumentException("Field '" + fieldPath + ".host' must be a non-blank hostname string");
        }
        int port = DEFAULT_MINECRAFT_PORT;
        JsonValue portVal = obj.get("port");
        if (portVal != null && !(portVal instanceof JsonValue.JsonNull)) {
            if (!(portVal instanceof JsonValue.JsonNumber pn) || !pn.isInteger()) {
                throw new IllegalArgumentException("Field '" + fieldPath + ".port' must be an integer [1..65535]");
            }
            try {
                port = pn.asIntExact();
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Field '" + fieldPath + ".port' out of integer range", e);
            }
        }
        return new GameEndpoint(hs.value(), port);
    }
}
