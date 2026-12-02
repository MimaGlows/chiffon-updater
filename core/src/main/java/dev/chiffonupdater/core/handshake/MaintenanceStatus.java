package dev.chiffonupdater.core.handshake;

import dev.chiffonupdater.core.json.JsonValue;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Signed server maintenance mode descriptor inside {@link HandshakePayload} (P0-3).
 *
 * <p>When {@code enabled == true}, clients immediately halt before environment checks,
 * agreement prompts, or downloads and render the localized maintenance message and optional ETA.
 */
public record MaintenanceStatus(
        boolean enabled,
        Map<String, String> message,
        Optional<String> eta
) {
    public static final MaintenanceStatus DISABLED = new MaintenanceStatus(false, Map.of(), Optional.empty());

    public MaintenanceStatus {
        Objects.requireNonNull(message, "message");
        Map<String, String> normalized = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : message.entrySet()) {
            if (entry.getKey() != null && !entry.getKey().isBlank() && entry.getValue() != null) {
                String trimmed = entry.getValue().trim();
                if (!trimmed.isEmpty()) {
                    normalized.put(entry.getKey().trim().toLowerCase(Locale.ROOT), trimmed);
                }
            }
        }
        message = Map.copyOf(normalized);
        Objects.requireNonNull(eta, "eta");
        eta = eta.map(String::trim).filter(s -> !s.isEmpty());
    }

    public static MaintenanceStatus of(boolean enabled, Map<String, String> message, String eta) {
        return new MaintenanceStatus(enabled, message != null ? message : Map.of(), Optional.ofNullable(eta));
    }

    public Optional<String> messageFor(String localeCode) {
        return pickLocale(message, localeCode);
    }

    public JsonValue.JsonObject toJson() {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("enabled", new JsonValue.JsonBoolean(enabled));
        if (!message.isEmpty()) {
            Map<String, JsonValue> msgObj = new LinkedHashMap<>();
            for (Map.Entry<String, String> e : message.entrySet()) {
                msgObj.put(e.getKey(), new JsonValue.JsonString(e.getValue()));
            }
            obj.put("message", new JsonValue.JsonObject(msgObj));
        }
        eta.ifPresent(v -> obj.put("eta", new JsonValue.JsonString(v)));
        return new JsonValue.JsonObject(obj);
    }

    private static Optional<String> pickLocale(Map<String, String> localized, String localeCode) {
        if (localized == null || localized.isEmpty()) {
            return Optional.empty();
        }
        if (localeCode != null && !localeCode.isBlank()) {
            String norm = localeCode.trim().toLowerCase(Locale.ROOT).replace('-', '_');
            String exact = localized.get(norm);
            if (exact != null && !exact.isBlank()) {
                return Optional.of(exact);
            }
            if (norm.startsWith("zh")) {
                String zh = localized.get("zh_cn");
                if (zh != null && !zh.isBlank()) {
                    return Optional.of(zh);
                }
            } else if (norm.startsWith("en")) {
                String en = localized.get("en_us");
                if (en != null && !en.isBlank()) {
                    return Optional.of(en);
                }
            }
        }
        String zh = localized.get("zh_cn");
        if (zh != null && !zh.isBlank()) {
            return Optional.of(zh);
        }
        String en = localized.get("en_us");
        if (en != null && !en.isBlank()) {
            return Optional.of(en);
        }
        return localized.values().stream().filter(v -> v != null && !v.isBlank()).findFirst();
    }
}
