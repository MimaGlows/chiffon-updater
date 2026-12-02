package dev.chiffonupdater.core.config;

import java.net.URI;
import java.util.Objects;

/**
 * Named mirror endpoint declared in {@code config/chiffon-updater.json}.
 */
public record MirrorSpec(
        String id,
        String label,
        URI baseUrl
) {
    public MirrorSpec {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(label, "label");
        Objects.requireNonNull(baseUrl, "baseUrl");
        id = id.trim();
        label = label.trim();
        if (id.isEmpty()) {
            throw new IllegalArgumentException("mirror id must not be blank");
        }
        if (label.isEmpty()) {
            throw new IllegalArgumentException("mirror label must not be blank");
        }
    }
}
