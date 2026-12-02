package dev.chiffonupdater.core.manifest;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Extracted metadata and {@code [index]} table from {@code pack.toml}.
 */
public record PackTomlIndexInfo(
        String file,
        String hashFormat,
        String hash,
        String packName,
        String packVersion,
        String packFormat,
        Map<String, String> versions
) {
    public PackTomlIndexInfo {
        Objects.requireNonNull(file, "file");
        Objects.requireNonNull(hashFormat, "hashFormat");
        Objects.requireNonNull(hash, "hash");
        versions = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(versions, "versions")));
    }
}
