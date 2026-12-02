package dev.chiffonupdater.core.auth;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Opaque per-path authorization material (query parameters and HTTP headers) appended to an already
 * host-validated download URL without ever altering its host or path (FR-3.14).
 */
public record PathAuthMaterial(
        Map<String, String> queryParams,
        Map<String, String> headers
) {
    public static final PathAuthMaterial EMPTY = new PathAuthMaterial(Map.of(), Map.of());

    public PathAuthMaterial {
        queryParams = copyValidatedMap(Objects.requireNonNull(queryParams, "queryParams"), "queryParams");
        headers = copyValidatedMap(Objects.requireNonNull(headers, "headers"), "headers");
    }

    public boolean isEmpty() {
        return queryParams.isEmpty() && headers.isEmpty();
    }

    private static Map<String, String> copyValidatedMap(Map<String, String> source, String fieldName) {
        if (source.isEmpty()) {
            return Map.of();
        }
        Map<String, String> copy = new LinkedHashMap<>(source.size());
        for (Map.Entry<String, String> entry : source.entrySet()) {
            String key = Objects.requireNonNull(entry.getKey(), fieldName + " key");
            String value = Objects.requireNonNull(entry.getValue(), fieldName + " value for '" + key + "'");
            if (key.isBlank()) {
                throw new IllegalArgumentException(fieldName + " key must not be blank");
            }
            copy.put(key, value);
        }
        return Collections.unmodifiableMap(copy);
    }
}
