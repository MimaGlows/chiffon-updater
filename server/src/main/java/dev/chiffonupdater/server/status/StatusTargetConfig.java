package dev.chiffonupdater.server.status;

import dev.chiffonupdater.core.json.JsonValue;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Server-side static allowlisted Minecraft SLP probe target configured ONLY in local
 * {@code ServerConfig} or {@code workspace.json}.
 *
 * <p>Security red line: {@link #host()} and {@link #port()} are strictly server-internal configuration
 * and MUST NEVER be serialized into public {@code /api/v1/status} responses.
 */
public record StatusTargetConfig(
        String id,
        String name,
        String host,
        int port,
        String mode,
        boolean enabled,
        boolean primary
) {
    public static final String MODE_SLP = "slp";
    public static final int DEFAULT_PORT = 25565;
    private static final Pattern ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

    public StatusTargetConfig {
        Objects.requireNonNull(id, "id");
        id = id.trim();
        if (!ID_PATTERN.matcher(id).matches()) {
            throw new IllegalArgumentException("Status target id must match [A-Za-z0-9._-]{1,64}, got '" + id + "'");
        }
        name = (name == null || name.isBlank()) ? id : name.trim();
        if (name.length() > 128) {
            throw new IllegalArgumentException("Status target name exceeds 128 characters");
        }
        Objects.requireNonNull(host, "host");
        host = host.trim();
        if (host.isEmpty() || host.length() > 253 || host.contains("://") || host.indexOf('/') >= 0) {
            throw new IllegalArgumentException("Invalid status target host: '" + host + "'");
        }
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (c <= 0x20 || c == 0x7F) {
                throw new IllegalArgumentException("Status target host contains whitespace or control chars");
            }
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Status target port must be in [1, 65535], got " + port);
        }
        String normMode = (mode == null || mode.isBlank()) ? MODE_SLP : mode.trim().toLowerCase(Locale.ROOT);
        if (!MODE_SLP.equals(normMode)) {
            throw new IllegalArgumentException("Unsupported status target mode '" + mode + "' (expected 'slp')");
        }
        mode = normMode;
    }

    /**
     * Admin-only full serialization (includes internal {@code host} and {@code port} for workbench editing).
     */
    public JsonValue.JsonObject toAdminJson() {
        Map<String, JsonValue> m = new LinkedHashMap<>();
        m.put("id", new JsonValue.JsonString(id));
        m.put("name", new JsonValue.JsonString(name));
        m.put("host", new JsonValue.JsonString(host));
        m.put("port", JsonValue.JsonNumber.of(port));
        m.put("mode", new JsonValue.JsonString(mode));
        m.put("enabled", JsonValue.JsonBoolean.of(enabled));
        m.put("primary", JsonValue.JsonBoolean.of(primary));
        return new JsonValue.JsonObject(m);
    }

    public static StatusTargetConfig fromJson(JsonValue val, String fieldPath) {
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw new IllegalArgumentException("'" + fieldPath + "' must be a JSON object");
        }
        JsonValue idVal = obj.get("id");
        if (!(idVal instanceof JsonValue.JsonString idStr) || idStr.value().isBlank()) {
            throw new IllegalArgumentException("'" + fieldPath + ".id' is required");
        }
        String name = (obj.get("name") instanceof JsonValue.JsonString ns && !ns.value().isBlank())
                ? ns.value()
                : idStr.value();
        JsonValue hostVal = obj.get("host");
        if (!(hostVal instanceof JsonValue.JsonString hostStr) || hostStr.value().isBlank()) {
            throw new IllegalArgumentException("'" + fieldPath + ".host' is required");
        }
        int port = DEFAULT_PORT;
        JsonValue portVal = obj.get("port");
        if (portVal != null && !(portVal instanceof JsonValue.JsonNull)) {
            if (!(portVal instanceof JsonValue.JsonNumber pn) || !pn.isInteger()) {
                throw new IllegalArgumentException("'" + fieldPath + ".port' must be an integer [1..65535]");
            }
            try {
                port = pn.asIntExact();
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("'" + fieldPath + ".port' out of integer range", e);
            }
        }
        String mode = (obj.get("mode") instanceof JsonValue.JsonString ms && !ms.value().isBlank())
                ? ms.value()
                : MODE_SLP;
        boolean enabled = !(obj.get("enabled") instanceof JsonValue.JsonBoolean eb) || eb.value();
        boolean primary = (obj.get("primary") instanceof JsonValue.JsonBoolean pb) && pb.value();
        return new StatusTargetConfig(idStr.value(), name, hostStr.value(), port, mode, enabled, primary);
    }
}
