package dev.chiffonupdater.core.auth;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Vendor-agnostic download authorization grant returned by {@link DownloadAuthorizer}.
 *
 * <p>Strictly obeys FR-3.14: carries ONLY opaque per-path query parameters, headers, redaction keys,
 * and an optional expiry timestamp. It NEVER supplies hosts, URLs, or file hashes.
 */
public record AuthorizationGrant(
        Map<String, PathAuthMaterial> perPathGrants,
        Set<String> redactKeys,
        Instant expiresAt
) {
    public static final AuthorizationGrant EMPTY = new AuthorizationGrant(Map.of(), Set.of(), null);

    public AuthorizationGrant {
        Objects.requireNonNull(perPathGrants, "perPathGrants");
        Objects.requireNonNull(redactKeys, "redactKeys");

        Map<String, PathAuthMaterial> grantsCopy = new LinkedHashMap<>(perPathGrants.size());
        for (Map.Entry<String, PathAuthMaterial> entry : perPathGrants.entrySet()) {
            String pathKey = normalizePathKey(Objects.requireNonNull(entry.getKey(), "perPathGrants key"));
            PathAuthMaterial material = Objects.requireNonNull(entry.getValue(), "perPathGrants value");
            grantsCopy.put(pathKey, material);
        }
        perPathGrants = Collections.unmodifiableMap(grantsCopy);

        Set<String> keysCopy = new LinkedHashSet<>(redactKeys.size());
        for (String key : redactKeys) {
            if (key != null && !key.isBlank()) {
                keysCopy.add(key.trim().toLowerCase(Locale.ROOT));
            }
        }
        redactKeys = Collections.unmodifiableSet(keysCopy);
    }

    public PathAuthMaterial materialFor(String normalizedRelativePath) {
        if (normalizedRelativePath == null || perPathGrants.isEmpty()) {
            return PathAuthMaterial.EMPTY;
        }
        PathAuthMaterial material = perPathGrants.get(normalizePathKey(normalizedRelativePath));
        return material != null ? material : PathAuthMaterial.EMPTY;
    }

    public boolean isExpiredAt(Instant now) {
        return expiresAt != null && now != null && !now.isBefore(expiresAt);
    }

    public static String normalizePathKey(String rawPath) {
        String normalized = rawPath.replace('\\', '/').trim();
        while (normalized.startsWith("/")) {
            normalized = normalized.substring(1);
        }
        return normalized;
    }
}
