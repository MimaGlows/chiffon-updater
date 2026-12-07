package dev.chiffonupdater.core.manifest;

import java.util.Locale;

/**
 * Packaging format of an {@link OptionalItemSpec} entry.
 */
public enum OptionalArchiveFormat {
    /** Single direct file delivered through Packwiz {@code index-client-*.toml}. */
    RAW("raw"),
    /** Directory ZIP archive delivered through a dedicated safe extractor (e.g. {@link OptionalCategory#SAVES}). */
    ZIP_DIR("zip_dir");

    private final String jsonValue;

    OptionalArchiveFormat(String jsonValue) {
        this.jsonValue = jsonValue;
    }

    public String jsonValue() {
        return jsonValue;
    }

    public static OptionalArchiveFormat parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return RAW;
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "raw" -> RAW;
            case "zip_dir" -> ZIP_DIR;
            default -> throw new IllegalArgumentException(
                    "Unknown optional archive_format '" + raw + "' (expected raw | zip_dir)"
            );
        };
    }
}
